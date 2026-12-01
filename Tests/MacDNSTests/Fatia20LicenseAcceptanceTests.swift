// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation
import Shared
import XCTest

@testable import MacDNS
@testable import MacDNSAgent

/// End-to-end functional acceptance tests for Slice 2.0 (Test-First Foundation).
///
/// Exercises real `LicenseManager`, `LicenseStateFileStore`, and
/// `LicenseInfoFileFallback` over real loopback TCP HTTP/1.1 with Ed25519
/// Keygen signatures and isolated temporary directories.
final class Fatia20LicenseAcceptanceTests: XCTestCase {
    private static let disabledRetryPolicy = LicenseRetryPolicy(maxAttempts: 0)
    private static let testTrialToken = "test-trial-token"
    private static let defaultFingerprint =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    private static let accountId = LicenseManager.KeygenConfig.accountId
    private static let trialPolicyId = LicenseManager.KeygenConfig.trialPolicyId
    private static let productId = LicenseManager.KeygenConfig.productId

    // MARK: - 1. Fresh Install Trial Creation

    func testFreshInstallTrialCreationEndToEnd() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let licensePath = dir.appendingPathComponent("license.json")
        let store = LicenseTestStore(path: licensePath)
        let signer = LoopbackKeygenSigner()
        let trialCreated = LockedBox(false)
        let sawTrialAuthHeader = LockedBox(false)
        let fingerprint = Self.defaultFingerprint
        let now = Date(timeIntervalSince1970: floor(Date().timeIntervalSince1970))

        let server = try LoopbackHTTPTestServer { request in
            if request.method == "POST",
                request.path.hasSuffix("/licenses/actions/validate-key")
            {
                let nonce = Self.extractNonce(from: request.body) ?? 0
                let body: Data
                if trialCreated.get() {
                    body = Self.trialLookupActiveBody(
                        licenseId: "trial-1",
                        fingerprint: fingerprint,
                        expiry: "2030-01-01T00:00:00Z",
                        nonce: nonce
                    )
                } else {
                    body = Self.trialLookupNotFoundBody(nonce: nonce)
                }
                let signed = signer.signResponse(
                    method: request.method,
                    path: request.path,
                    date: now,
                    body: body
                )
                return .reply(status: signed.status, headers: signed.headers, body: signed.body)
            }

            if request.method == "POST", request.path.hasSuffix("/licenses") {
                if Self.headerValue("authorization", in: request.headers)
                    == "Bearer \(Self.testTrialToken)"
                {
                    sawTrialAuthHeader.set(true)
                }
                trialCreated.set(true)
                let body = Self.trialCreateBody(
                    licenseId: "trial-1",
                    fingerprint: fingerprint,
                    expiry: "2030-01-01T00:00:00Z"
                )
                let signed = signer.signResponse(
                    method: request.method,
                    path: request.path,
                    date: now,
                    body: body,
                    status: 201
                )
                return .reply(status: signed.status, headers: signed.headers, body: signed.body)
            }

            return .resetConnection
        }
        defer { server.stop() }

        let session = server.makeRedirectingURLSession()
        defer { session.invalidateAndCancel() }

        let manager = makeManager(
            session: session,
            licensePath: licensePath,
            signer: signer,
            fingerprint: fingerprint,
            wallClock: { now }
        )

        let allowed = await manager.ensureValidLicense()
        let info = await manager.getLicenseInfo()

        XCTAssertTrue(allowed)
        XCTAssertTrue(sawTrialAuthHeader.get())
        XCTAssertEqual(info.status, .trial)
        XCTAssertTrue(info.isServiceAllowed)
        XCTAssertLessThanOrEqual(
            server.recordedRequests().count,
            LicenseRequestBudget.maxRequestsPerOperation
        )

        XCTAssertTrue(FileManager.default.fileExists(atPath: licensePath.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: store.trustedTimePath.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: store.failClosedPath.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: store.admissionJournalPath.path))
        XCTAssertEqual(try Self.posixPermissions(of: licensePath), 0o600)
        XCTAssertEqual(try Self.posixPermissions(of: store.trustedTimePath), 0o600)

        let fallback = LicenseInfoFileFallback(path: licensePath).load()
        XCTAssertEqual(fallback.info?.status, .trial)
        XCTAssertEqual(fallback.info?.isServiceAllowed, true)
        XCTAssertNil(fallback.failureDescription)
    }

    // MARK: - 2. Fresh Install Offline Fails Closed and Recovers

    func testFreshInstallOfflineFailsClosedAndRecoversOnSignedTrial() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let licensePath = dir.appendingPathComponent("license.json")
        let store = LicenseTestStore(path: licensePath)
        let signer = LoopbackKeygenSigner()
        let fingerprint = Self.defaultFingerprint
        let now = Date(timeIntervalSince1970: floor(Date().timeIntervalSince1970))

        let server = try LoopbackHTTPTestServer { _ in
            .resetConnection
        }
        defer { server.stop() }

        let session = server.makeRedirectingURLSession()
        defer { session.invalidateAndCancel() }

        let manager = makeManager(
            session: session,
            licensePath: licensePath,
            signer: signer,
            fingerprint: fingerprint,
            wallClock: { now }
        )

        let offlineAllowed = await manager.ensureValidLicense()
        let offlineServiceAllowed = await manager.isServiceAllowed()
        let offlineInfo = await manager.getLicenseInfo()

        XCTAssertFalse(offlineAllowed)
        XCTAssertFalse(offlineServiceAllowed)
        XCTAssertFalse(manager.cachedServiceAllowed())
        XCTAssertEqual(offlineInfo.status, .unknown)
        XCTAssertFalse(offlineInfo.isServiceAllowed)
        XCTAssertFalse(
            FileManager.default.fileExists(atPath: licensePath.path),
            "Offline fresh install must not persist unverified state or grant fake grace"
        )

        // Bring the loopback Keygen server online with a signed trial flow.
        let trialCreated = LockedBox(false)
        server.setHandler { request in
            if request.method == "POST",
                request.path.hasSuffix("/licenses/actions/validate-key")
            {
                let nonce = Self.extractNonce(from: request.body) ?? 0
                let body =
                    trialCreated.get()
                    ? Self.trialLookupActiveBody(
                        licenseId: "trial-recovered",
                        fingerprint: fingerprint,
                        expiry: "2030-01-01T00:00:00Z",
                        nonce: nonce
                    )
                    : Self.trialLookupNotFoundBody(nonce: nonce)
                let signed = signer.signResponse(
                    method: request.method,
                    path: request.path,
                    date: now,
                    body: body
                )
                return .reply(status: signed.status, headers: signed.headers, body: signed.body)
            }
            if request.method == "POST", request.path.hasSuffix("/licenses") {
                trialCreated.set(true)
                let body = Self.trialCreateBody(
                    licenseId: "trial-recovered",
                    fingerprint: fingerprint,
                    expiry: "2030-01-01T00:00:00Z"
                )
                let signed = signer.signResponse(
                    method: request.method,
                    path: request.path,
                    date: now,
                    body: body,
                    status: 201
                )
                return .reply(status: signed.status, headers: signed.headers, body: signed.body)
            }
            return .resetConnection
        }

        let recoveredAllowed = await manager.ensureValidLicense()
        let recoveredInfo = await manager.getLicenseInfo()

        XCTAssertTrue(recoveredAllowed)
        XCTAssertEqual(recoveredInfo.status, .trial)
        XCTAssertTrue(recoveredInfo.isServiceAllowed)
        XCTAssertTrue(FileManager.default.fileExists(atPath: licensePath.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: store.trustedTimePath.path))
    }

    // MARK: - 3. Paid Activation & MACHINE_LIMIT_EXCEEDED Stale-Machine Reactivation

    func testPaidActivationAndMachineLimitStaleMachineReactivationWithinBudget() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let licensePath = dir.appendingPathComponent("license.json")
        let signer = LoopbackKeygenSigner()
        let fingerprint = Self.defaultFingerprint
        let now = Date(timeIntervalSince1970: floor(Date().timeIntervalSince1970))

        // Phase 1: Paid activation (NO_MACHINE -> POST /machines 201 -> validate-key VALID).
        let activated = LockedBox(false)
        let server = try LoopbackHTTPTestServer { request in
            if request.method == "POST",
                request.path.hasSuffix("/licenses/actions/validate-key")
            {
                let nonce = Self.extractNonce(from: request.body) ?? 0
                let body =
                    activated.get()
                    ? Self.paidValidBody(
                        licenseId: "lic-paid-1",
                        key: "PAID-KEY-001",
                        fingerprint: fingerprint,
                        expiry: "2030-01-01T00:00:00Z",
                        nonce: nonce
                    )
                    : Self.paidNoMachineBody(
                        licenseId: "lic-paid-1",
                        key: "PAID-KEY-001",
                        fingerprint: fingerprint,
                        expiry: "2030-01-01T00:00:00Z",
                        nonce: nonce
                    )
                let signed = signer.signResponse(
                    method: request.method,
                    path: request.path,
                    date: now,
                    body: body
                )
                return .reply(status: signed.status, headers: signed.headers, body: signed.body)
            }
            if request.method == "POST", request.path.hasSuffix("/machines") {
                activated.set(true)
                let body = Data(
                    #"{"data":{"id":"machine-paid-1","attributes":{"fingerprint":"\#(fingerprint)"},"relationships":{"license":{"data":{"type":"licenses","id":"lic-paid-1"}}}}}"#
                        .utf8
                )
                let signed = signer.signResponse(
                    method: request.method,
                    path: request.path,
                    date: now,
                    body: body,
                    status: 201
                )
                return .reply(status: signed.status, headers: signed.headers, body: signed.body)
            }
            return .resetConnection
        }
        defer { server.stop() }

        let session = server.makeRedirectingURLSession()
        defer { session.invalidateAndCancel() }

        let manager = makeManager(
            session: session,
            licensePath: licensePath,
            signer: signer,
            fingerprint: fingerprint,
            wallClock: { now }
        )

        let activationResult = await manager.activateLicense(key: "PAID-KEY-001")
        guard case .success = activationResult else {
            return XCTFail("Expected paid activation success, got \(activationResult)")
        }
        XCTAssertLessThanOrEqual(
            server.recordedRequests().count,
            LicenseRequestBudget.maxRequestsPerOperation
        )

        let savedAfterActivation = try readSavedState(at: licensePath)
        XCTAssertEqual(savedAfterActivation.status, .valid)
        XCTAssertEqual(savedAfterActivation.licenseKey, "PAID-KEY-001")
        XCTAssertEqual(savedAfterActivation.machineId, "machine-paid-1")
        XCTAssertNotNil(savedAfterActivation.validationReceipt)

        // Phase 2: MACHINE_LIMIT_EXCEEDED during validation reactivation blocks service.
        server.resetRecordedRequests()
        server.setHandler { request in
            if request.method == "POST",
                request.path.hasSuffix("/licenses/actions/validate-key")
            {
                let nonce = Self.extractNonce(from: request.body) ?? 0
                let body = Self.paidNoMachineBody(
                    licenseId: "lic-paid-1",
                    key: "PAID-KEY-001",
                    fingerprint: fingerprint,
                    expiry: "2030-01-01T00:00:00Z",
                    nonce: nonce
                )
                let signed = signer.signResponse(
                    method: request.method,
                    path: request.path,
                    date: now,
                    body: body
                )
                return .reply(status: signed.status, headers: signed.headers, body: signed.body)
            }
            if request.method == "POST", request.path.hasSuffix("/machines") {
                let body = Data(
                    #"{"errors":[{"title":"Unprocessable resource","detail":"machine count has exceeded maximum allowed for license (2)","code":"MACHINE_LIMIT_EXCEEDED","source":{"pointer":"/data"}}]}"#
                        .utf8
                )
                let signed = signer.signResponse(
                    method: request.method,
                    path: request.path,
                    date: now,
                    body: body,
                    status: 422
                )
                return .reply(status: signed.status, headers: signed.headers, body: signed.body)
            }
            return .resetConnection
        }

        let blockedAtLimit = await manager.ensureValidLicense()
        XCTAssertFalse(blockedAtLimit)
        XCTAssertLessThanOrEqual(
            server.recordedRequests().count,
            LicenseRequestBudget.maxRequestsPerOperation
        )
        let savedAtLimit = try readSavedState(at: licensePath)
        XCTAssertEqual(savedAtLimit.status, .invalid)
        XCTAssertNil(savedAtLimit.machineId)
        XCTAssertEqual(savedAtLimit.machineReactivationPending, true)

        // Phase 3: Stale-machine reactivation via FINGERPRINT_TAKEN -> GET /machines -> validate-key.
        server.resetRecordedRequests()
        let seatReclaimed = LockedBox(false)
        server.setHandler { request in
            if request.method == "POST",
                request.path.hasSuffix("/licenses/actions/validate-key")
            {
                let nonce = Self.extractNonce(from: request.body) ?? 0
                let body =
                    seatReclaimed.get()
                    ? Self.paidValidBody(
                        licenseId: "lic-paid-1",
                        key: "PAID-KEY-001",
                        fingerprint: fingerprint,
                        expiry: "2030-01-01T00:00:00Z",
                        nonce: nonce
                    )
                    : Self.paidNoMachineBody(
                        licenseId: "lic-paid-1",
                        key: "PAID-KEY-001",
                        fingerprint: fingerprint,
                        expiry: "2030-01-01T00:00:00Z",
                        nonce: nonce
                    )
                let signed = signer.signResponse(
                    method: request.method,
                    path: request.path,
                    date: now,
                    body: body
                )
                return .reply(status: signed.status, headers: signed.headers, body: signed.body)
            }
            if request.method == "POST", request.path.hasSuffix("/machines") {
                let body = Data(
                    #"{"errors":[{"title":"Unprocessable resource","detail":"has already been taken","code":"FINGERPRINT_TAKEN","source":{"pointer":"/data/attributes/fingerprint"}}]}"#
                        .utf8
                )
                let signed = signer.signResponse(
                    method: request.method,
                    path: request.path,
                    date: now,
                    body: body,
                    status: 422
                )
                return .reply(status: signed.status, headers: signed.headers, body: signed.body)
            }
            if request.method == "GET", request.path.contains("/machines?") {
                seatReclaimed.set(true)
                let body = Data(#"{"data":[{"id":"machine-reclaimed"}]}"#.utf8)
                let signed = signer.signResponse(
                    method: request.method,
                    path: request.path,
                    date: now,
                    body: body
                )
                return .reply(status: signed.status, headers: signed.headers, body: signed.body)
            }
            return .resetConnection
        }

        let reactivated = await manager.ensureValidLicense()
        XCTAssertTrue(reactivated)
        XCTAssertEqual(
            server.recordedRequests().count,
            LicenseRequestBudget.maxRequestsPerOperation
        )
        let savedAfterReactivation = try readSavedState(at: licensePath)
        XCTAssertEqual(savedAfterReactivation.status, .valid)
        XCTAssertEqual(savedAfterReactivation.machineId, "machine-reclaimed")
        XCTAssertEqual(savedAfterReactivation.machineReactivationPending, false)
        XCTAssertNotNil(savedAfterReactivation.validationReceipt)
    }

    // MARK: - 4. 72h Offline Grace Strictly from Verified Receipt Across Restart

    func testOfflineGraceEnforcedStrictlyFromVerifiedReceiptAcrossRestart() async throws {
        let rootDir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: rootDir) }

        let seedDir = rootDir.appendingPathComponent("seed")
        try FileManager.default.createDirectory(at: seedDir, withIntermediateDirectories: true)
        let seedLicensePath = seedDir.appendingPathComponent("license.json")

        let signer = LoopbackKeygenSigner()
        let fingerprint = Self.defaultFingerprint
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)

        let server = try LoopbackHTTPTestServer { request in
            if request.method == "POST",
                request.path.hasSuffix("/licenses/actions/validate-key")
            {
                let nonce = Self.extractNonce(from: request.body) ?? 0
                let body = Self.paidValidBody(
                    licenseId: "lic-grace-1",
                    key: "GRACE-KEY-001",
                    fingerprint: fingerprint,
                    expiry: "2030-01-01T00:00:00Z",
                    nonce: nonce
                )
                let signed = signer.signResponse(
                    method: request.method,
                    path: request.path,
                    date: t0,
                    body: body
                )
                return .reply(status: signed.status, headers: signed.headers, body: signed.body)
            }
            if request.method == "POST", request.path.hasSuffix("/machines") {
                let body = Data(
                    #"{"data":{"id":"machine-grace-1","attributes":{"fingerprint":"\#(fingerprint)"},"relationships":{"license":{"data":{"type":"licenses","id":"lic-grace-1"}}}}}"#
                        .utf8
                )
                let signed = signer.signResponse(
                    method: request.method,
                    path: request.path,
                    date: t0,
                    body: body,
                    status: 201
                )
                return .reply(status: signed.status, headers: signed.headers, body: signed.body)
            }
            return .resetConnection
        }
        defer { server.stop() }

        let session = server.makeRedirectingURLSession()
        defer { session.invalidateAndCancel() }

        // Obtain a real signed receipt and trusted-time sidecar at t0.
        let initialManager = makeManager(
            session: session,
            licensePath: seedLicensePath,
            signer: signer,
            fingerprint: fingerprint,
            wallClock: { t0 },
            monotonicClock: { 1_000 }
        )
        let activation = await initialManager.activateLicense(key: "GRACE-KEY-001")
        guard case .success = activation else {
            return XCTFail("Expected activation success, got \(activation)")
        }

        // Go completely offline for all restart checks.
        server.setHandler { _ in .resetConnection }

        // Case A: Brand-new manager at +71h with matching fingerprint -> allowed.
        let dir71h = try copyDirectory(seedDir, to: rootDir.appendingPathComponent("plus-71h"))
        let manager71h = makeManager(
            session: session,
            licensePath: dir71h.appendingPathComponent("license.json"),
            signer: signer,
            fingerprint: fingerprint,
            wallClock: { t0.addingTimeInterval(71 * 3_600) },
            monotonicClock: { 100 }
        )
        let allowedAt71h = await manager71h.ensureValidLicense()
        let serviceAllowedAt71h = await manager71h.isServiceAllowed()
        XCTAssertTrue(allowedAt71h)
        XCTAssertTrue(serviceAllowedAt71h)

        // Case B: Brand-new manager at +73h with matching fingerprint -> denied and fail-closed latched.
        let dir73h = try copyDirectory(seedDir, to: rootDir.appendingPathComponent("plus-73h"))
        let license73h = dir73h.appendingPathComponent("license.json")
        let manager73h = makeManager(
            session: session,
            licensePath: license73h,
            signer: signer,
            fingerprint: fingerprint,
            wallClock: { t0.addingTimeInterval(73 * 3_600) },
            monotonicClock: { 100 }
        )
        let allowedAt73h = await manager73h.ensureValidLicense()
        let serviceAllowedAt73h = await manager73h.isServiceAllowed()
        XCTAssertFalse(allowedAt73h)
        XCTAssertFalse(serviceAllowedAt73h)
        XCTAssertTrue(
            FileManager.default.fileExists(
                atPath: LicenseTestStore(path: license73h).failClosedPath.path
            )
        )

        // Case C: Brand-new manager at +10h with mismatched fingerprint -> denied.
        let dirMismatch = try copyDirectory(
            seedDir, to: rootDir.appendingPathComponent("mismatch-10h"))
        let managerMismatch = makeManager(
            session: session,
            licensePath: dirMismatch.appendingPathComponent("license.json"),
            signer: signer,
            fingerprint: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            wallClock: { t0.addingTimeInterval(10 * 3_600) },
            monotonicClock: { 100 }
        )
        let allowedMismatch = await managerMismatch.ensureValidLicense()
        let serviceAllowedMismatch = await managerMismatch.isServiceAllowed()
        XCTAssertFalse(allowedMismatch)
        XCTAssertFalse(serviceAllowedMismatch)

        // Case D: Brand-new manager at +73h AFTER user edits expiresAt & lastValidatedAt 10 years forward -> denied.
        let dirTampered = try copyDirectory(
            seedDir, to: rootDir.appendingPathComponent("tampered-73h"))
        let tamperedLicensePath = dirTampered.appendingPathComponent("license.json")
        var tamperedState = try readSavedState(at: tamperedLicensePath)
        let tenYearsLater = t0.addingTimeInterval(10 * 365 * 24 * 3_600)
        tamperedState.expiresAt = tenYearsLater
        tamperedState.lastValidatedAt = tenYearsLater
        try JSONCoding.encoder.encode(tamperedState).write(to: tamperedLicensePath, options: .atomic)

        let managerTampered = makeManager(
            session: session,
            licensePath: tamperedLicensePath,
            signer: signer,
            fingerprint: fingerprint,
            wallClock: { t0.addingTimeInterval(73 * 3_600) },
            monotonicClock: { 100 }
        )
        let allowedTampered = await managerTampered.ensureValidLicense()
        let serviceAllowedTampered = await managerTampered.isServiceAllowed()
        XCTAssertFalse(allowedTampered)
        XCTAssertFalse(serviceAllowedTampered)
        XCTAssertTrue(
            FileManager.default.fileExists(
                atPath: LicenseTestStore(path: tamperedLicensePath).failClosedPath.path
            )
        )
    }

    // MARK: - 5. Forged / Tampered Keygen Responses Keep Fail-Closed Latch Engaged

    func testForgedOrTamperedKeygenResponsesRejectedAndKeepFailClosedLatchEngaged() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let licensePath = dir.appendingPathComponent("license.json")
        let store = LicenseTestStore(path: licensePath)
        let realSigner = LoopbackKeygenSigner()
        let rogueSigner = LoopbackKeygenSigner()
        let fingerprint = Self.defaultFingerprint
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)

        let seeded = LicenseState(
            licenseKey: "PAID-KEY-FORGE",
            licenseId: "lic-forge-1",
            machineId: "machine-forge-1",
            status: .valid,
            expiresAt: Date(timeIntervalSince1970: 1_893_456_000),
            lastValidatedAt: t0
        )
        XCTAssertTrue(store.save(seeded))
        XCTAssertTrue(
            store.saveFailClosedState(
                LicenseTestFailClosedState(reason: .networkGraceExpired, engagedAt: t0)
            )
        )

        enum AttackMode: Sendable {
            case badSignature
            case tamperedBody
            case wrongNonce
            case genuine
        }
        let mode = LockedBox<AttackMode>(.badSignature)

        let server = try LoopbackHTTPTestServer { request in
            let nonce = Self.extractNonce(from: request.body) ?? 0
            switch mode.get() {
            case .badSignature:
                let body = Self.paidValidBody(
                    licenseId: "lic-forge-1",
                    key: "PAID-KEY-FORGE",
                    fingerprint: fingerprint,
                    expiry: "2030-01-01T00:00:00Z",
                    nonce: nonce
                )
                let signed = rogueSigner.signResponse(
                    method: request.method,
                    path: request.path,
                    date: t0,
                    body: body
                )
                return .reply(status: signed.status, headers: signed.headers, body: signed.body)

            case .tamperedBody:
                let body = Self.paidValidBody(
                    licenseId: "lic-forge-1",
                    key: "PAID-KEY-FORGE",
                    fingerprint: fingerprint,
                    expiry: "2030-01-01T00:00:00Z",
                    nonce: nonce
                )
                let signed = realSigner.signResponse(
                    method: request.method,
                    path: request.path,
                    date: t0,
                    body: body
                )
                var tampered = signed.body
                tampered.append(Data(" ".utf8))
                return .reply(status: signed.status, headers: signed.headers, body: tampered)

            case .wrongNonce:
                let body = Self.paidValidBody(
                    licenseId: "lic-forge-1",
                    key: "PAID-KEY-FORGE",
                    fingerprint: fingerprint,
                    expiry: "2030-01-01T00:00:00Z",
                    nonce: nonce &+ 1
                )
                let signed = realSigner.signResponse(
                    method: request.method,
                    path: request.path,
                    date: t0,
                    body: body
                )
                return .reply(status: signed.status, headers: signed.headers, body: signed.body)

            case .genuine:
                let body = Self.paidValidBody(
                    licenseId: "lic-forge-1",
                    key: "PAID-KEY-FORGE",
                    fingerprint: fingerprint,
                    expiry: "2030-01-01T00:00:00Z",
                    nonce: nonce
                )
                let signed = realSigner.signResponse(
                    method: request.method,
                    path: request.path,
                    date: t0,
                    body: body
                )
                return .reply(status: signed.status, headers: signed.headers, body: signed.body)
            }
        }
        defer { server.stop() }

        let session = server.makeRedirectingURLSession()
        defer { session.invalidateAndCancel() }

        let manager = makeManager(
            session: session,
            licensePath: licensePath,
            signer: realSigner,
            fingerprint: fingerprint,
            wallClock: { t0 }
        )

        for attack in [AttackMode.badSignature, .tamperedBody, .wrongNonce] {
            mode.set(attack)
            let allowed = await manager.ensureValidLicense()
            let serviceAllowed = await manager.isServiceAllowed()
            XCTAssertFalse(allowed, "Attack \(attack) must be rejected")
            XCTAssertFalse(serviceAllowed, "Attack \(attack) must keep service blocked")
            XCTAssertTrue(
                FileManager.default.fileExists(atPath: store.failClosedPath.path),
                "Attack \(attack) must keep fail-closed latch engaged"
            )
        }

        // Genuine signed response with matching nonce clears the latch.
        mode.set(.genuine)
        let recovered = await manager.ensureValidLicense()
        let recoveredAllowed = await manager.isServiceAllowed()
        XCTAssertTrue(recovered)
        XCTAssertTrue(recoveredAllowed)
        XCTAssertFalse(FileManager.default.fileExists(atPath: store.failClosedPath.path))
    }

    // MARK: - 6. Corrupt license.json & Symlink Refusal

    func testCorruptLicenseFileAndSymlinkFailClosedAndLeaveExternalFileUntouched() async throws {
        // Part A: Corrupt license.json fails closed on both Agent and App fallback.
        let corruptDir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: corruptDir) }

        let corruptLicensePath = corruptDir.appendingPathComponent("license.json")
        let corruptStore = LicenseTestStore(path: corruptLicensePath)
        try Data("{ corrupt json".utf8).write(to: corruptLicensePath)

        let signer = LoopbackKeygenSigner()
        let server = try LoopbackHTTPTestServer { _ in .resetConnection }
        defer { server.stop() }

        let session = server.makeRedirectingURLSession()
        defer { session.invalidateAndCancel() }

        let corruptManager = makeManager(
            session: session,
            licensePath: corruptLicensePath,
            signer: signer
        )
        let corruptAllowed = await corruptManager.ensureValidLicense()
        let corruptServiceAllowed = await corruptManager.isServiceAllowed()
        XCTAssertFalse(corruptAllowed)
        XCTAssertFalse(corruptServiceAllowed)
        XCTAssertEqual(
            server.recordedRequests().count,
            0,
            "Corrupt license.json must not fall back to fresh-install trial creation"
        )
        XCTAssertTrue(FileManager.default.fileExists(atPath: corruptStore.failClosedPath.path))

        let corruptFallback = LicenseInfoFileFallback(path: corruptLicensePath).load()
        XCTAssertEqual(corruptFallback.info?.status, .unknown)
        XCTAssertEqual(corruptFallback.info?.isServiceAllowed, false)
        XCTAssertNotNil(corruptFallback.failureDescription)

        // Part B: Symlink planted at license.json pointing outside temp dir is refused
        // and leaves the external file completely untouched.
        let symlinkDir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: symlinkDir) }
        let externalDir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: externalDir) }

        let externalFile = externalDir.appendingPathComponent("external-sentinel.txt")
        let sentinelText = "EXTERNAL-SENTINEL-UNTOUCHED"
        try Data(sentinelText.utf8).write(to: externalFile)

        let symlinkLicensePath = symlinkDir.appendingPathComponent("license.json")
        let symlinkStore = LicenseTestStore(path: symlinkLicensePath)
        try FileManager.default.createSymbolicLink(
            at: symlinkLicensePath,
            withDestinationURL: externalFile
        )

        let symlinkManager = makeManager(
            session: session,
            licensePath: symlinkLicensePath,
            signer: signer
        )
        let symlinkAllowed = await symlinkManager.ensureValidLicense()
        let symlinkServiceAllowed = await symlinkManager.isServiceAllowed()
        XCTAssertFalse(symlinkAllowed)
        XCTAssertFalse(symlinkServiceAllowed)
        XCTAssertTrue(FileManager.default.fileExists(atPath: symlinkStore.failClosedPath.path))

        let symlinkFallback = LicenseInfoFileFallback(path: symlinkLicensePath).load()
        XCTAssertEqual(symlinkFallback.info?.isServiceAllowed, false)
        XCTAssertNotNil(symlinkFallback.failureDescription)

        XCTAssertEqual(
            try String(contentsOf: externalFile, encoding: .utf8),
            sentinelText,
            "External target of planted symlink must remain untouched"
        )
    }

    // MARK: - 7. Wall-Clock Rollback Across Restart

    func testWallClockRollbackAcrossRestartDeniedOfflineAndRecoversOnlineWithNonce() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let licensePath = dir.appendingPathComponent("license.json")
        let signer = LoopbackKeygenSigner()
        let fingerprint = Self.defaultFingerprint
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)

        let server = try LoopbackHTTPTestServer { request in
            if request.method == "POST",
                request.path.hasSuffix("/licenses/actions/validate-key")
            {
                let nonce = Self.extractNonce(from: request.body) ?? 0
                let body = Self.paidValidBody(
                    licenseId: "lic-clock-1",
                    key: "CLOCK-KEY-001",
                    fingerprint: fingerprint,
                    expiry: "2030-01-01T00:00:00Z",
                    nonce: nonce
                )
                let signed = signer.signResponse(
                    method: request.method,
                    path: request.path,
                    date: t0,
                    body: body
                )
                return .reply(status: signed.status, headers: signed.headers, body: signed.body)
            }
            if request.method == "POST", request.path.hasSuffix("/machines") {
                let body = Data(
                    #"{"data":{"id":"machine-clock-1","attributes":{"fingerprint":"\#(fingerprint)"},"relationships":{"license":{"data":{"type":"licenses","id":"lic-clock-1"}}}}}"#
                        .utf8
                )
                let signed = signer.signResponse(
                    method: request.method,
                    path: request.path,
                    date: t0,
                    body: body,
                    status: 201
                )
                return .reply(status: signed.status, headers: signed.headers, body: signed.body)
            }
            return .resetConnection
        }
        defer { server.stop() }

        let session = server.makeRedirectingURLSession()
        defer { session.invalidateAndCancel() }

        let initialManager = makeManager(
            session: session,
            licensePath: licensePath,
            signer: signer,
            fingerprint: fingerprint,
            wallClock: { t0 },
            monotonicClock: { 1_000 }
        )
        let activation = await initialManager.activateLicense(key: "CLOCK-KEY-001")
        guard case .success = activation else {
            return XCTFail("Expected activation success, got \(activation)")
        }

        // Simulate restart with wall clock rolled back by 1 hour while offline.
        server.setHandler { _ in .resetConnection }
        let rolledBackNow = t0.addingTimeInterval(-3_600)
        let restartedManager = makeManager(
            session: session,
            licensePath: licensePath,
            signer: signer,
            fingerprint: fingerprint,
            wallClock: { rolledBackNow },
            monotonicClock: { 50 }
        )

        let offlineAllowed = await restartedManager.ensureValidLicense()
        let offlineServiceAllowed = await restartedManager.isServiceAllowed()
        XCTAssertFalse(offlineAllowed)
        XCTAssertFalse(offlineServiceAllowed)

        // Online signed validate-key with matching nonce anchors trusted clock and recovers.
        let serverTimeOnline = t0.addingTimeInterval(60)
        server.setHandler { request in
            let nonce = Self.extractNonce(from: request.body) ?? 0
            let body = Self.paidValidBody(
                licenseId: "lic-clock-1",
                key: "CLOCK-KEY-001",
                fingerprint: fingerprint,
                expiry: "2030-01-01T00:00:00Z",
                nonce: nonce
            )
            let signed = signer.signResponse(
                method: request.method,
                path: request.path,
                date: serverTimeOnline,
                body: body
            )
            return .reply(status: signed.status, headers: signed.headers, body: signed.body)
        }

        let onlineAllowed = await restartedManager.ensureValidLicense()
        let onlineInfo = await restartedManager.getLicenseInfo()
        XCTAssertTrue(onlineAllowed)
        XCTAssertEqual(onlineInfo.status, .valid)
        XCTAssertTrue(onlineInfo.isServiceAllowed)
    }

    // MARK: - 8. Periodic Validation Lifecycle & Rapid Toggling

    func testPeriodicValidationLifecycleAndRapidToggling() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let licensePath = dir.appendingPathComponent("license.json")
        let signer = LoopbackKeygenSigner()
        let fingerprint = Self.defaultFingerprint
        let now = Date(timeIntervalSince1970: floor(Date().timeIntervalSince1970))

        let server = try LoopbackHTTPTestServer { request in
            let nonce = Self.extractNonce(from: request.body) ?? 0
            let body = Self.trialLookupActiveBody(
                licenseId: "trial-timer-1",
                fingerprint: fingerprint,
                expiry: "2030-01-01T00:00:00Z",
                nonce: nonce
            )
            let signed = signer.signResponse(
                method: request.method,
                path: request.path,
                date: now,
                body: body
            )
            return .reply(status: signed.status, headers: signed.headers, body: signed.body)
        }
        defer { server.stop() }

        let session = server.makeRedirectingURLSession()
        defer { session.invalidateAndCancel() }

        let manager = makeManager(
            session: session,
            licensePath: licensePath,
            signer: signer,
            fingerprint: fingerprint,
            wallClock: { now }
        )
        defer { manager.setServicesRunning(false) }

        let allowed = await manager.ensureValidLicense()
        XCTAssertTrue(allowed)
        let scheduledBeforeStart = await manager.isValidationScheduled()
        XCTAssertFalse(
            scheduledBeforeStart,
            "Periodic validation must not arm while services are stopped"
        )

        manager.setServicesRunning(true)
        let scheduledWhileRunning = await manager.isValidationScheduled()
        XCTAssertTrue(scheduledWhileRunning)

        manager.setServicesRunning(false)
        let scheduledAfterStop = await manager.isValidationScheduled()
        XCTAssertFalse(scheduledAfterStop)

        // Rapid toggling ending with false must leave no validation timer scheduled.
        for _ in 0..<20 {
            manager.setServicesRunning(true)
            manager.setServicesRunning(false)
        }

        let scheduledAfterRapidToggle = await manager.isValidationScheduled()
        XCTAssertFalse(scheduledAfterRapidToggle)
    }

    // MARK: - 9. App LicenseInfoFileFallback Interoperability

    func testAppLicenseInfoFileFallbackInteroperability() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        // 1. Missing support directory -> fresh install (nil info, nil failure).
        let missingSupportPath = dir
            .appendingPathComponent("not-yet-created")
            .appendingPathComponent("license.json")
        let freshOutcome = LicenseInfoFileFallback(path: missingSupportPath).load()
        XCTAssertNil(freshOutcome.info)
        XCTAssertNil(freshOutcome.failureDescription)

        // 2. Active license persisted by real LicenseManager -> allowed.
        let licensePath = dir.appendingPathComponent("license.json")
        let store = LicenseTestStore(path: licensePath)
        let signer = LoopbackKeygenSigner()
        let fingerprint = Self.defaultFingerprint
        let now = Date(timeIntervalSince1970: floor(Date().timeIntervalSince1970))

        let server = try LoopbackHTTPTestServer { request in
            let nonce = Self.extractNonce(from: request.body) ?? 0
            let body = Self.trialLookupActiveBody(
                licenseId: "trial-interop-1",
                fingerprint: fingerprint,
                expiry: "2030-01-01T00:00:00Z",
                nonce: nonce
            )
            let signed = signer.signResponse(
                method: request.method,
                path: request.path,
                date: now,
                body: body
            )
            return .reply(status: signed.status, headers: signed.headers, body: signed.body)
        }
        defer { server.stop() }

        let session = server.makeRedirectingURLSession()
        defer { session.invalidateAndCancel() }

        let manager = makeManager(
            session: session,
            licensePath: licensePath,
            signer: signer,
            fingerprint: fingerprint,
            wallClock: { now }
        )
        let allowed = await manager.ensureValidLicense()
        XCTAssertTrue(allowed)

        let activeOutcome = LicenseInfoFileFallback(path: licensePath).load()
        XCTAssertEqual(activeOutcome.info?.status, .trial)
        XCTAssertEqual(activeOutcome.info?.isServiceAllowed, true)
        XCTAssertNil(activeOutcome.failureDescription)

        // 3. .fail-closed sidecar blocks App fallback.
        XCTAssertTrue(
            store.saveFailClosedState(
                LicenseTestFailClosedState(reason: .networkGraceExpired, engagedAt: now)
            )
        )
        let failClosedOutcome = LicenseInfoFileFallback(path: licensePath).load()
        XCTAssertEqual(failClosedOutcome.info?.isServiceAllowed, false)
        XCTAssertNotNil(failClosedOutcome.failureDescription)
        XCTAssertTrue(store.clearFailClosedState())

        // 4. .admission-journal sidecar blocks App fallback.
        XCTAssertTrue(
            store.saveAdmissionJournal(LicenseTestAdmissionJournalEntry(armedAt: now))
        )
        let journalOutcome = LicenseInfoFileFallback(path: licensePath).load()
        XCTAssertEqual(journalOutcome.info?.isServiceAllowed, false)
        XCTAssertNotNil(journalOutcome.failureDescription)
    }

    // MARK: - 10. Per-Request Timeout Enforcement

    func testPerRequestTimeoutEnforcementFailsCleanlyWithoutHanging() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let licensePath = dir.appendingPathComponent("license.json")
        let signer = LoopbackKeygenSigner()
        let fingerprint = Self.defaultFingerprint
        let now = Date(timeIntervalSince1970: floor(Date().timeIntervalSince1970))

        let server = try LoopbackHTTPTestServer { request in
            let nonce = Self.extractNonce(from: request.body) ?? 0
            let body = Self.trialLookupActiveBody(
                licenseId: "trial-slow",
                fingerprint: fingerprint,
                expiry: "2030-01-01T00:00:00Z",
                nonce: nonce
            )
            let signed = signer.signResponse(
                method: request.method,
                path: request.path,
                date: now,
                body: body
            )
            return .reply(
                status: signed.status,
                headers: signed.headers,
                body: signed.body,
                delaySeconds: 2.5
            )
        }
        defer { server.stop() }

        let shortTimeout: TimeInterval = 0.35
        let session = server.makeRedirectingURLSession(timeout: shortTimeout)
        defer { session.invalidateAndCancel() }

        let manager = makeManager(
            session: session,
            licensePath: licensePath,
            signer: signer,
            fingerprint: fingerprint,
            wallClock: { now }
        )

        let started = Date()
        let allowed = await manager.ensureValidLicense()
        let elapsed = Date().timeIntervalSince(started)

        XCTAssertFalse(allowed)
        XCTAssertLessThan(
            elapsed,
            2.0,
            "Slow response exceeding session timeout must fail cleanly without hanging"
        )
        let serviceAllowed = await manager.isServiceAllowed()
        XCTAssertFalse(serviceAllowed)
    }

    // MARK: - 10. Dangling license.json symlink fails closed with zero Keygen calls

    func testDanglingLicenseSymlinkFailsClosedWithZeroKeygenRequests() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let licensePath = dir.appendingPathComponent("license.json")
        try FileManager.default.createSymbolicLink(
            at: licensePath,
            withDestinationURL: dir.appendingPathComponent("nonexistent-target.json")
        )

        let signer = LoopbackKeygenSigner()
        let server = try LoopbackHTTPTestServer { _ in
            .resetConnection
        }
        defer { server.stop() }

        let session = server.makeRedirectingURLSession()
        defer { session.invalidateAndCancel() }

        let manager = makeManager(
            session: session,
            licensePath: licensePath,
            signer: signer
        )

        await manager.initialize()
        let allowed = await manager.ensureValidLicense()
        XCTAssertFalse(allowed)
        XCTAssertFalse(manager.cachedServiceAllowed())
        XCTAssertTrue(
            server.recordedRequests().isEmpty,
            "Dangling license.json symlink must fail closed without contacting Keygen"
        )
    }

    // MARK: - Private Helpers

    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fatia20-license-acceptance-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func copyDirectory(_ source: URL, to destination: URL) throws -> URL {
        try FileManager.default.copyItem(at: source, to: destination)
        return destination
    }

    private func makeManager(
        session: URLSession,
        licensePath: URL,
        signer: LoopbackKeygenSigner,
        fingerprint: String = Fatia20LicenseAcceptanceTests.defaultFingerprint,
        wallClock: @escaping @Sendable () -> Date = { Date() },
        monotonicClock: @escaping @Sendable () -> TimeInterval = {
            Double(clock_gettime_nsec_np(CLOCK_MONOTONIC)) / 1_000_000_000
        }
    ) -> LicenseManager {
        LicenseManager(
            session: session,
            licensePath: licensePath,
            validationWaitTimeout: 10,
            fingerprintProvider: { fingerprint },
            verifier: signer.makeVerifier(),
            retryPolicy: Self.disabledRetryPolicy,
            wallClock: wallClock,
            monotonicClock: monotonicClock,
            trialToken: Self.testTrialToken
        )
    }

    private func readSavedState(at path: URL) throws -> LicenseState {
        try JSONCoding.decoder.decode(LicenseState.self, from: Data(contentsOf: path))
    }

    private static func posixPermissions(of file: URL) throws -> Int {
        let attrs = try FileManager.default.attributesOfItem(atPath: file.path)
        let mode = try XCTUnwrap(attrs[.posixPermissions] as? NSNumber)
        return mode.intValue & 0o777
    }

    private static func headerValue(_ name: String, in headers: [String: String]) -> String? {
        let lower = name.lowercased()
        for (key, value) in headers where key.lowercased() == lower {
            return value
        }
        return nil
    }

    private static func extractNonce(from body: Data) -> Int? {
        guard
            let json = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
            let meta = json["meta"] as? [String: Any],
            let nonce = meta["nonce"] as? NSNumber
        else {
            return nil
        }
        return nonce.intValue
    }

    private static func trialLookupNotFoundBody(nonce: Int) -> Data {
        Data(#"{"meta":{"valid":false,"code":"NOT_FOUND","nonce":\#(nonce)},"data":null}"#.utf8)
    }

    private static func trialCreateBody(
        licenseId: String,
        fingerprint: String,
        expiry: String
    ) -> Data {
        Data(
            #"{"data":{"id":"\#(licenseId)","relationships":{"policy":{"data":{"type":"policies","id":"\#(trialPolicyId)"}}},"attributes":{"key":"\#(fingerprint)","expiry":"\#(expiry)"}}}"#
                .utf8
        )
    }

    private static func trialLookupActiveBody(
        licenseId: String,
        fingerprint: String,
        expiry: String,
        nonce: Int
    ) -> Data {
        Data(
            #"{"meta":{"valid":false,"code":"NO_MACHINES","nonce":\#(nonce)},"data":{"id":"\#(licenseId)","relationships":{"policy":{"data":{"type":"policies","id":"\#(trialPolicyId)"}}},"attributes":{"key":"\#(fingerprint)","expiry":"\#(expiry)"}}}"#
                .utf8
        )
    }

    private static func paidValidBody(
        licenseId: String,
        key: String,
        fingerprint: String,
        expiry: String,
        nonce: Int
    ) -> Data {
        Data(
            #"{"meta":{"valid":true,"code":"VALID","nonce":\#(nonce),"scope":{"fingerprint":"\#(fingerprint)","product":"\#(productId)"}},"data":{"id":"\#(licenseId)","attributes":{"key":"\#(key)","expiry":"\#(expiry)"}}}"#
                .utf8
        )
    }

    private static func paidNoMachineBody(
        licenseId: String,
        key: String,
        fingerprint: String,
        expiry: String,
        nonce: Int
    ) -> Data {
        Data(
            #"{"meta":{"valid":false,"code":"NO_MACHINE","nonce":\#(nonce),"scope":{"fingerprint":"\#(fingerprint)","product":"\#(productId)"}},"data":{"id":"\#(licenseId)","attributes":{"key":"\#(key)","expiry":"\#(expiry)"}}}"#
                .utf8
        )
    }
}

private final class LockedBox<Value: Sendable>: @unchecked Sendable {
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
