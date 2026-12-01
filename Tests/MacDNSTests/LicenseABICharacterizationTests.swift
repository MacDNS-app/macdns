// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNS
@testable import MacDNSAgent

/// Gate 2A characterization of the Wave 2 license ABI fixtures.
///
/// Each JSON file under `Tests/Fixtures/license-abi/` pins the `meta` inputs
/// and `baseline` outputs produced by today's Swift implementation. The Rust
/// port runs the exact same fixture files in `cargo test`.
final class LicenseABICharacterizationTests: XCTestCase {
    private static func fixtureURL(_ filename: String, file: StaticString = #filePath) -> URL {
        URL(fileURLWithPath: "\(file)")
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Fixtures/license-abi")
            .appendingPathComponent(filename)
    }

    private static func loadFixture<T: Decodable>(_ filename: String, as type: T.Type) throws -> T {
        let url = fixtureURL(filename)
        let data = try Data(contentsOf: url)
        return try JSONDecoder().decode(T.self, from: data)
    }

    // MARK: - license-fingerprint.json

    func testLicenseFingerprintFixture() async throws {
        let fixture = try Self.loadFixture(
            "license-fingerprint.json",
            as: FingerprintFixtureFile.self
        )
        XCTAssertEqual(fixture.baselineSource, "swift")
        XCTAssertFalse(fixture.vectors.isEmpty)

        for vector in fixture.vectors {
            switch vector.meta.op {
            case "fingerprint_compute":
                let platformUUID = try XCTUnwrap(vector.meta.platformUUID, vector.name)
                let modelIdentifier = try XCTUnwrap(vector.meta.modelIdentifier, vector.name)
                let serial: HardwareIdentityReading.Serial =
                    vector.meta.serial.map(HardwareIdentityReading.Serial.present) ?? .absent
                let reading = HardwareIdentityReading(
                    platformUUID: platformUUID,
                    serial: serial,
                    modelIdentifier: modelIdentifier
                )
                let actual = MachineFingerprintPolicy.fingerprint(for: reading)
                XCTAssertEqual(actual, vector.baseline.fingerprint, vector.name)

            case "fingerprint_resolve_sequence":
                let samples = try XCTUnwrap(vector.meta.samples, vector.name)
                let counter = ResolveRecorder(samples: samples)
                let resolution = await MachineFingerprintPolicy.resolve(
                    read: { counter.nextSample() },
                    sleep: { _ in counter.recordSleep() }
                )

                let (status, fingerprint): (String, String?)
                switch resolution {
                case .fingerprint(let fp):
                    status = "fingerprint"
                    fingerprint = fp
                case .unreadable:
                    status = "unreadable"
                    fingerprint = nil
                case .unstable:
                    status = "unstable"
                    fingerprint = nil
                }

                XCTAssertEqual(status, vector.baseline.status, vector.name)
                XCTAssertEqual(fingerprint, vector.baseline.fingerprint, vector.name)
                XCTAssertEqual(counter.readCount, vector.baseline.readCount, vector.name)
                XCTAssertEqual(counter.sleepCount, vector.baseline.sleepCount, vector.name)

            default:
                XCTFail("Unknown fingerprint op \(vector.meta.op) in \(vector.name)")
            }
        }
    }

    // MARK: - license-signature-verify.json

    func testLicenseSignatureVerifyFixture() throws {
        let fixture = try Self.loadFixture(
            "license-signature-verify.json",
            as: SignatureVerifyFixtureFile.self
        )
        XCTAssertEqual(fixture.baselineSource, "swift")
        XCTAssertFalse(fixture.vectors.isEmpty)

        for vector in fixture.vectors {
            switch vector.meta.op {
            case "verify_response":
                let verifier = LicenseResponseVerifier(
                    accountId: vector.meta.accountId,
                    publicKeyHex: vector.meta.publicKeyHex,
                    host: vector.meta.expectedHost,
                    freshnessTolerance: vector.meta.freshnessToleranceSecs
                        ?? LicenseResponseVerifier.defaultFreshnessTolerance
                )
                let urlString = try XCTUnwrap(vector.meta.url, vector.name)
                let url = try XCTUnwrap(URL(string: urlString), vector.name)
                var request = URLRequest(url: url)
                request.httpMethod = vector.meta.method

                var headers: [String: String] = [:]
                if let sig = vector.meta.signatureHeader {
                    headers["Keygen-Signature"] = sig
                }
                if let digest = vector.meta.digestHeader {
                    headers["Digest"] = digest
                }
                if let date = vector.meta.dateHeader {
                    headers["Date"] = date
                }
                let response = try XCTUnwrap(
                    HTTPURLResponse(
                        url: url,
                        statusCode: 200,
                        httpVersion: nil,
                        headerFields: headers
                    ),
                    vector.name
                )
                let body = Data((vector.meta.body ?? "").utf8)
                let now = vector.meta.nowEpochSecs.map { Date(timeIntervalSince1970: $0) }
                let result = verifier.verify(
                    request: request,
                    response: response,
                    body: body,
                    expectedNonce: vector.meta.expectedNonce,
                    now: now
                )
                XCTAssertEqual(encodeVerifyResult(result), vector.baseline, vector.name)

            case "verify_stored_receipt":
                let verifier = LicenseResponseVerifier(
                    accountId: vector.meta.accountId,
                    publicKeyHex: vector.meta.publicKeyHex,
                    host: vector.meta.expectedHost
                )
                let urlString = try XCTUnwrap(vector.meta.url, vector.name)
                let url = try XCTUnwrap(URL(string: urlString), vector.name)
                let method = try XCTUnwrap(vector.meta.method, vector.name)
                let receipt = LicenseValidationReceipt(
                    body: Data(try XCTUnwrap(vector.meta.receiptBody, vector.name).utf8),
                    date: try XCTUnwrap(vector.meta.receiptDate, vector.name),
                    signature: try XCTUnwrap(vector.meta.receiptSignature, vector.name)
                )
                let result = verifier.verify(stored: receipt, method: method, url: url)
                XCTAssertEqual(encodeVerifyResult(result), vector.baseline, vector.name)

            default:
                XCTFail("Unknown signature verify op \(vector.meta.op) in \(vector.name)")
            }
        }
    }

    // MARK: - license-trusted-clock.json

    func testLicenseTrustedClockFixture() throws {
        let fixture = try Self.loadFixture(
            "license-trusted-clock.json",
            as: TrustedClockFixtureFile.self
        )
        XCTAssertEqual(fixture.baselineSource, "swift")
        XCTAssertFalse(fixture.vectors.isEmpty)

        for vector in fixture.vectors {
            XCTAssertEqual(vector.meta.op, "trusted_clock_sequence", vector.name)
            let tempRoot = FileManager.default.temporaryDirectory
                .appendingPathComponent("macdns-clock-fixture-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: tempRoot) }

            let licensePath: URL
            if vector.meta.initialDiskState == "lock_unusable" {
                licensePath = tempRoot
                    .appendingPathComponent("nonexistent-dir")
                    .appendingPathComponent("license.json")
            } else {
                licensePath = tempRoot.appendingPathComponent("license.json")
            }
            let store = LicenseStateFileStore(path: licensePath)

            switch vector.meta.initialDiskState {
            case "empty", "lock_unusable":
                break
            case "trusted_time_mark":
                let markSecs = try XCTUnwrap(vector.meta.initialMarkEpochSecs, vector.name)
                XCTAssertTrue(
                    store.saveTrustedTimeMark(
                        LicenseTrustedTimeMark(serverTime: Date(timeIntervalSince1970: markSecs))
                    ),
                    vector.name
                )
            case "persisted_license_no_mark":
                let lastVal = try XCTUnwrap(vector.meta.initialLastValidatedEpochSecs, vector.name)
                let state = LicenseState(
                    status: .valid,
                    lastValidatedAt: Date(timeIntervalSince1970: lastVal)
                )
                XCTAssertTrue(store.save(state), vector.name)
            case "persisted_license_no_last_validated":
                let state = LicenseState(status: .valid, lastValidatedAt: nil)
                XCTAssertTrue(store.save(state), vector.name)
            case "corrupt_mark":
                try Data("{not-json".utf8).write(to: store.trustedTimePath)
            case "mark_is_directory":
                try FileManager.default.createDirectory(
                    at: store.trustedTimePath,
                    withIntermediateDirectories: true
                )
            default:
                XCTFail("Unknown initial_disk_state \(vector.meta.initialDiskState) in \(vector.name)")
                continue
            }

            let clockBox = MutableClockBox(
                wall: Date(timeIntervalSince1970: vector.meta.initialWallEpochSecs),
                uptime: vector.meta.initialUptimeSecs
            )
            let clock = LicenseTrustedClock(
                store: store,
                wallClock: { clockBox.wall },
                uptime: { clockBox.uptime },
                tolerance: vector.meta.toleranceSecs
            )

            for (index, step) in vector.steps.enumerated() {
                let label = "\(vector.name) step[\(index)]"
                switch step.meta.op {
                case "restore":
                    clock.restore()
                    XCTAssertEqual(
                        clock.persistedHighWaterMark?.timeIntervalSince1970,
                        step.baseline.persistedHighWaterMarkEpochSecs,
                        label
                    )

                case "now":
                    let reading = clock.now()
                    switch reading {
                    case .trusted(let date):
                        XCTAssertEqual(step.baseline.trusted, true, label)
                        XCTAssertEqual(date.timeIntervalSince1970, step.baseline.dateEpochSecs, label)
                        XCTAssertNil(step.baseline.distrust, label)
                    case .untrusted(let distrust):
                        XCTAssertEqual(step.baseline.trusted, false, label)
                        XCTAssertNil(step.baseline.dateEpochSecs, label)
                        XCTAssertEqual(encodeClockDistrust(distrust), step.baseline.distrust, label)
                    }

                case "set_wall_clock":
                    let wall = try XCTUnwrap(step.meta.wallEpochSecs, label)
                    clockBox.wall = Date(timeIntervalSince1970: wall)

                case "set_uptime":
                    let uptime = try XCTUnwrap(step.meta.uptimeSecs, label)
                    clockBox.uptime = uptime

                case "record":
                    let serverSecs = try XCTUnwrap(step.meta.serverTimeEpochSecs, label)
                    let evidence = try LicenseTestResponseSigner.makeEvidence(
                        serverTime: Date(timeIntervalSince1970: serverSecs)
                    )
                    let persisted = clock.record(evidence)
                    XCTAssertEqual(persisted, step.baseline.persisted, label)
                    XCTAssertEqual(
                        clock.persistedHighWaterMark?.timeIntervalSince1970,
                        step.baseline.persistedHighWaterMarkEpochSecs,
                        label
                    )

                case "observe":
                    let serverSecs = try XCTUnwrap(step.meta.serverTimeEpochSecs, label)
                    let evidence = try LicenseTestResponseSigner.makeEvidence(
                        serverTime: Date(timeIntervalSince1970: serverSecs)
                    )
                    clock.observe(evidence)
                    XCTAssertEqual(
                        clock.persistedHighWaterMark?.timeIntervalSince1970,
                        step.baseline.persistedHighWaterMarkEpochSecs,
                        label
                    )

                case "acknowledge_stored":
                    let serverSecs = try XCTUnwrap(step.meta.serverTimeEpochSecs, label)
                    let evidence = try LicenseTestResponseSigner.makeEvidence(
                        serverTime: Date(timeIntervalSince1970: serverSecs)
                    )
                    clock.acknowledge(stored: evidence)
                    XCTAssertEqual(
                        clock.persistedHighWaterMark?.timeIntervalSince1970,
                        step.baseline.persistedHighWaterMarkEpochSecs,
                        label
                    )

                default:
                    XCTFail("Unknown trusted clock step op \(step.meta.op) in \(label)")
                }
            }
        }
    }

    // MARK: - license-fail-closed.json

    func testLicenseFailClosedFixture() throws {
        let fixture = try Self.loadFixture(
            "license-fail-closed.json",
            as: FailClosedFixtureFile.self
        )
        XCTAssertEqual(fixture.baselineSource, "swift")
        XCTAssertFalse(fixture.vectors.isEmpty)

        for vector in fixture.vectors {
            switch vector.meta.op {
            case "fail_closed_is_runnable_status":
                let status = try parseLicenseStatus(XCTUnwrap(vector.meta.status, vector.name))
                let actual = LicenseFailClosedPolicy.isRunnableStatus(status)
                XCTAssertEqual(actual, vector.baseline.runnable, vector.name)

            case "fail_closed_effective_deadline":
                let status = try parseLicenseStatus(XCTUnwrap(vector.meta.status, vector.name))
                let state = LicenseState(
                    status: status,
                    expiresAt: vector.meta.stateExpiresAtEpochSecs.map {
                        Date(timeIntervalSince1970: $0)
                    },
                    machineReactivationPending: vector.meta.machineReactivationPending
                )
                let proof: LicenseOfflineProof? = vector.meta.proofValidatedAtEpochSecs.map {
                    LicenseOfflineProof(
                        validatedAt: Date(timeIntervalSince1970: $0),
                        expiresAt: vector.meta.proofExpiresAtEpochSecs.map {
                            Date(timeIntervalSince1970: $0)
                        }
                    )
                }
                let deadline = LicenseFailClosedPolicy.effectiveDeadline(for: state, proof: proof)
                XCTAssertEqual(
                    deadline?.timeIntervalSince1970,
                    vector.baseline.deadlineEpochSecs,
                    vector.name
                )
                XCTAssertEqual(
                    LicenseFailClosedPolicy.gracePeriod,
                    vector.baseline.gracePeriodSecs,
                    vector.name
                )

            case "fail_closed_grace_hours_remaining":
                let status = try parseLicenseStatus(XCTUnwrap(vector.meta.status, vector.name))
                let state = LicenseState(
                    status: status,
                    expiresAt: vector.meta.stateExpiresAtEpochSecs.map {
                        Date(timeIntervalSince1970: $0)
                    },
                    machineReactivationPending: vector.meta.machineReactivationPending
                )
                let proof: LicenseOfflineProof? = vector.meta.proofValidatedAtEpochSecs.map {
                    LicenseOfflineProof(
                        validatedAt: Date(timeIntervalSince1970: $0),
                        expiresAt: vector.meta.proofExpiresAtEpochSecs.map {
                            Date(timeIntervalSince1970: $0)
                        }
                    )
                }
                let now = Date(
                    timeIntervalSince1970: try XCTUnwrap(vector.meta.nowEpochSecs, vector.name)
                )
                let hours = LicenseFailClosedPolicy.graceHoursRemaining(
                    state,
                    proof: proof,
                    now: now
                )
                XCTAssertEqual(hours, vector.baseline.hours, vector.name)

            case "fail_closed_allows_service":
                let status = try parseLicenseStatus(XCTUnwrap(vector.meta.status, vector.name))
                let state = LicenseState(
                    status: status,
                    expiresAt: vector.meta.expiresAtEpochSecs.map {
                        Date(timeIntervalSince1970: $0)
                    },
                    machineReactivationPending: vector.meta.machineReactivationPending
                )
                let now = Date(
                    timeIntervalSince1970: try XCTUnwrap(vector.meta.nowEpochSecs, vector.name)
                )
                let allowed = LicenseFailClosedPolicy.allowsService(state, now: now)
                XCTAssertEqual(allowed, vector.baseline.allowed, vector.name)

            case "validation_schedule_next_interval":
                let now = Date(
                    timeIntervalSince1970: try XCTUnwrap(vector.meta.nowEpochSecs, vector.name)
                )
                let deadline = vector.meta.deadlineEpochSecs.map {
                    Date(timeIntervalSince1970: $0)
                }
                let maxInterval = try XCTUnwrap(vector.meta.maxIntervalSecs, vector.name)
                let interval = LicenseValidationSchedule.nextInterval(
                    now: now,
                    deadline: deadline,
                    maxInterval: maxInterval
                )
                XCTAssertEqual(interval, vector.baseline.intervalSecs, vector.name)

            case "block_reason_message":
                let latch = try vector.meta.latch.map(parseFailClosedReason)
                let message = LicenseBlockReason.message(
                    latch: latch,
                    clockTrusted: try XCTUnwrap(vector.meta.clockTrusted, vector.name),
                    licenseFileExists: try XCTUnwrap(vector.meta.licenseFileExists, vector.name),
                    operationInterrupted: try XCTUnwrap(vector.meta.operationInterrupted, vector.name),
                    machineIdentityUnavailable: try XCTUnwrap(
                        vector.meta.machineIdentityUnavailable,
                        vector.name
                    ),
                    checkUnanswered: try XCTUnwrap(vector.meta.checkUnanswered, vector.name)
                )
                XCTAssertEqual(message, vector.baseline.message, vector.name)

            case "keygen_api_error_parse":
                let body = Data(try XCTUnwrap(vector.meta.body, vector.name).utf8)
                let errors = KeygenAPIError.errors(in: body)
                XCTAssertEqual(errors.count, vector.baseline.count, vector.name)
                XCTAssertEqual(errors.first?.code, vector.baseline.firstCode, vector.name)
                XCTAssertEqual(errors.first?.pointer, vector.baseline.firstPointer, vector.name)
                XCTAssertEqual(errors.first?.detail, vector.baseline.firstDetail, vector.name)
                XCTAssertEqual(
                    errors.first?.trailingLimit,
                    vector.baseline.firstTrailingLimit,
                    vector.name
                )
                if let queryCode = vector.meta.queryCode,
                    let queryPointer = vector.meta.queryPointer
                {
                    XCTAssertEqual(
                        errors.contains(code: queryCode, pointer: queryPointer),
                        vector.baseline.containsCodePointer,
                        vector.name
                    )
                }

            case "retry_policy_delay":
                let policy = LicenseRetryPolicy(
                    baseDelay: try XCTUnwrap(vector.meta.baseDelaySecs, vector.name),
                    multiplier: try XCTUnwrap(vector.meta.multiplier, vector.name),
                    maxDelay: try XCTUnwrap(vector.meta.maxDelaySecs, vector.name)
                )
                let attempt = try XCTUnwrap(vector.meta.attempt, vector.name)
                XCTAssertEqual(
                    policy.delay(forAttempt: attempt),
                    vector.baseline.delaySecs,
                    vector.name
                )

            case "request_budget_constants":
                XCTAssertEqual(
                    LicenseRequestBudget.perRequest,
                    vector.baseline.perRequestSecs,
                    vector.name
                )
                XCTAssertEqual(
                    LicenseRequestBudget.maxRequestsPerOperation,
                    vector.baseline.maxRequestsPerOperation,
                    vector.name
                )
                XCTAssertEqual(
                    LicenseRequestBudget.localWork,
                    vector.baseline.localWorkSecs,
                    vector.name
                )
                XCTAssertEqual(
                    LicenseRequestBudget.operation,
                    vector.baseline.operationSecs,
                    vector.name
                )

            default:
                XCTFail("Unknown fail-closed op \(vector.meta.op) in \(vector.name)")
            }
        }
    }

    // MARK: - license-store-roundtrip.json

    func testLicenseStoreRoundtripFixture() throws {
        let fixture = try Self.loadFixture(
            "license-store-roundtrip.json",
            as: StoreRoundtripFixtureFile.self
        )
        XCTAssertEqual(fixture.baselineSource, "swift")
        XCTAssertFalse(fixture.vectors.isEmpty)

        for vector in fixture.vectors {
            switch vector.meta.op {
            case "store_json_roundtrip":
                let model = try XCTUnwrap(vector.meta.model, vector.name)
                let jsonText = try XCTUnwrap(vector.meta.jsonText, vector.name)
                let inputData = Data(jsonText.utf8)

                switch model {
                case "license_state":
                    let decoded = try JSONCoding.decoder.decode(LicenseState.self, from: inputData)
                    let reencoded = try JSONCoding.encoder.encode(decoded)
                    let roundtripped = try JSONCoding.decoder.decode(
                        LicenseState.self,
                        from: reencoded
                    )
                    XCTAssertEqual(roundtripped.status.rawValue, vector.baseline.status, vector.name)
                    XCTAssertEqual(roundtripped.licenseKey, vector.baseline.licenseKey, vector.name)
                    XCTAssertEqual(roundtripped.licenseId, vector.baseline.licenseId, vector.name)
                    XCTAssertEqual(roundtripped.machineId, vector.baseline.machineId, vector.name)
                    XCTAssertEqual(
                        roundtripped.expiresAt?.timeIntervalSinceReferenceDate,
                        vector.baseline.expiresAtRefSecs,
                        vector.name
                    )
                    XCTAssertEqual(
                        roundtripped.lastValidatedAt?.timeIntervalSinceReferenceDate,
                        vector.baseline.lastValidatedAtRefSecs,
                        vector.name
                    )
                    XCTAssertEqual(
                        roundtripped.deactivationPending,
                        vector.baseline.deactivationPending,
                        vector.name
                    )
                    XCTAssertEqual(
                        roundtripped.machineReactivationPending,
                        vector.baseline.machineReactivationPending,
                        vector.name
                    )
                    XCTAssertEqual(
                        roundtripped.validationReceipt?.body.base64EncodedString(),
                        vector.baseline.receiptBodyB64,
                        vector.name
                    )
                    XCTAssertEqual(
                        roundtripped.validationReceipt?.date,
                        vector.baseline.receiptDate,
                        vector.name
                    )
                    XCTAssertEqual(
                        roundtripped.validationReceipt?.signature,
                        vector.baseline.receiptSignature,
                        vector.name
                    )
                    try assertJSONObjectEquals(reencoded, inputData, label: vector.name)

                case "fail_closed_state":
                    let decoded = try JSONCoding.decoder.decode(
                        LicenseFailClosedState.self,
                        from: inputData
                    )
                    let reencoded = try JSONCoding.encoder.encode(decoded)
                    let roundtripped = try JSONCoding.decoder.decode(
                        LicenseFailClosedState.self,
                        from: reencoded
                    )
                    XCTAssertEqual(roundtripped.reason.rawValue, vector.baseline.reason, vector.name)
                    XCTAssertEqual(
                        roundtripped.engagedAt?.timeIntervalSinceReferenceDate,
                        vector.baseline.engagedAtRefSecs,
                        vector.name
                    )
                    try assertJSONObjectEquals(reencoded, inputData, label: vector.name)

                case "admission_journal_entry":
                    let decoded = try JSONCoding.decoder.decode(
                        LicenseAdmissionJournalEntry.self,
                        from: inputData
                    )
                    let reencoded = try JSONCoding.encoder.encode(decoded)
                    let roundtripped = try JSONCoding.decoder.decode(
                        LicenseAdmissionJournalEntry.self,
                        from: reencoded
                    )
                    XCTAssertEqual(
                        roundtripped.armedAt.timeIntervalSinceReferenceDate,
                        vector.baseline.armedAtRefSecs,
                        vector.name
                    )
                    try assertJSONObjectEquals(reencoded, inputData, label: vector.name)

                case "trusted_time_mark":
                    let decoded = try JSONCoding.decoder.decode(
                        LicenseTrustedTimeMark.self,
                        from: inputData
                    )
                    let reencoded = try JSONCoding.encoder.encode(decoded)
                    let roundtripped = try JSONCoding.decoder.decode(
                        LicenseTrustedTimeMark.self,
                        from: reencoded
                    )
                    XCTAssertEqual(
                        roundtripped.serverTime.timeIntervalSinceReferenceDate,
                        vector.baseline.serverTimeRefSecs,
                        vector.name
                    )
                    try assertJSONObjectEquals(reencoded, inputData, label: vector.name)

                default:
                    XCTFail("Unknown roundtrip model \(model) in \(vector.name)")
                }

            case "info_file_fallback":
                let tempRoot = FileManager.default.temporaryDirectory
                    .appendingPathComponent("macdns-fallback-fixture-\(UUID().uuidString)")
                let supportDirExists = try XCTUnwrap(vector.meta.supportDirExists, vector.name)
                if supportDirExists {
                    try FileManager.default.createDirectory(
                        at: tempRoot,
                        withIntermediateDirectories: true
                    )
                }
                defer { try? FileManager.default.removeItem(at: tempRoot) }

                let licensePath = tempRoot.appendingPathComponent("license.json")
                if let licenseJSON = vector.meta.licenseJson {
                    try Data(licenseJSON.utf8).write(to: licensePath)
                }
                if let failClosedJSON = vector.meta.failClosedJson {
                    try Data(failClosedJSON.utf8).write(
                        to: licensePath.appendingPathExtension("fail-closed")
                    )
                }
                if let journalJSON = vector.meta.admissionJournalJson {
                    try Data(journalJSON.utf8).write(
                        to: licensePath.appendingPathExtension("admission-journal")
                    )
                }

                let outcome = LicenseInfoFileFallback(path: licensePath).load()
                XCTAssertEqual(outcome.info != nil, vector.baseline.hasInfo, vector.name)
                XCTAssertEqual(outcome.info?.status.rawValue, vector.baseline.status, vector.name)
                XCTAssertEqual(
                    outcome.info?.isServiceAllowed,
                    vector.baseline.isServiceAllowed,
                    vector.name
                )
                XCTAssertEqual(
                    outcome.failureDescription != nil,
                    vector.baseline.failureDescriptionPresent,
                    vector.name
                )
                if let expectedDesc = vector.baseline.failureDescription {
                    XCTAssertEqual(outcome.failureDescription, expectedDesc, vector.name)
                }
                if let expectedPrefix = vector.baseline.failureDescriptionPrefix {
                    XCTAssertTrue(
                        outcome.failureDescription?.hasPrefix(expectedPrefix) == true,
                        "\(vector.name): expected prefix \(expectedPrefix), got \(String(describing: outcome.failureDescription))"
                    )
                }

            default:
                XCTFail("Unknown store roundtrip op \(vector.meta.op) in \(vector.name)")
            }
        }
    }

    // MARK: - Helpers

    private func encodeVerifyResult(
        _ result: Result<AuthoritativeEvidence, LicenseResponseVerificationFailure>
    ) -> SignatureVerifyBaseline {
        switch result {
        case .success(let evidence):
            return SignatureVerifyBaseline(
                valid: true,
                failure: nil,
                failureDetail: nil,
                serverTimeEpochSecs: evidence.serverTime.timeIntervalSince1970,
                requestTarget: evidence.requestTarget,
                hasReceipt: evidence.receipt != nil
            )
        case .failure(let failure):
            let (tag, detail): (String, String?)
            switch failure {
            case .verifyKeyNotConfigured: (tag, detail) = ("verify_key_not_configured", nil)
            case .unexpectedHost(let host): (tag, detail) = ("unexpected_host", host)
            case .malformedRequestTarget: (tag, detail) = ("malformed_request_target", nil)
            case .missingSignatureHeader: (tag, detail) = ("missing_signature_header", nil)
            case .malformedSignatureHeader: (tag, detail) = ("malformed_signature_header", nil)
            case .unsupportedAlgorithm(let alg): (tag, detail) = ("unsupported_algorithm", alg)
            case .keyIdMismatch: (tag, detail) = ("key_id_mismatch", nil)
            case .signedHeadersMismatch(let headers):
                (tag, detail) = ("signed_headers_mismatch", headers)
            case .missingDigestHeader: (tag, detail) = ("missing_digest_header", nil)
            case .digestMismatch: (tag, detail) = ("digest_mismatch", nil)
            case .missingDateHeader: (tag, detail) = ("missing_date_header", nil)
            case .malformedDateHeader: (tag, detail) = ("malformed_date_header", nil)
            case .staleResponse: (tag, detail) = ("stale_response", nil)
            case .freshnessUnverifiable: (tag, detail) = ("freshness_unverifiable", nil)
            case .signatureMismatch: (tag, detail) = ("signature_mismatch", nil)
            case .nonceMismatch: (tag, detail) = ("nonce_mismatch", nil)
            }
            return SignatureVerifyBaseline(
                valid: false,
                failure: tag,
                failureDetail: detail,
                serverTimeEpochSecs: nil,
                requestTarget: nil,
                hasReceipt: nil
            )
        }
    }

    private func encodeClockDistrust(_ distrust: LicenseClockDistrust) -> String {
        switch distrust {
        case .rollbackDetected: return "rollback_detected"
        case .markUnreadable: return "mark_unreadable"
        }
    }

    private func parseLicenseStatus(_ raw: String) throws -> LicenseStatus {
        guard let status = LicenseStatus(rawValue: raw) else {
            throw FixtureDecodeError("unknown license status: \(raw)")
        }
        return status
    }

    private func parseFailClosedReason(_ raw: String) throws -> LicenseFailClosedReason {
        guard let reason = LicenseFailClosedReason(rawValue: raw) else {
            throw FixtureDecodeError("unknown fail-closed reason: \(raw)")
        }
        return reason
    }

    private func assertJSONObjectEquals(_ lhs: Data, _ rhs: Data, label: String) throws {
        let lhsObj = try JSONSerialization.jsonObject(with: lhs) as? NSDictionary
        let rhsObj = try JSONSerialization.jsonObject(with: rhs) as? NSDictionary
        XCTAssertEqual(lhsObj, rhsObj, label)
    }
}

// MARK: - Support Types

private struct FixtureDecodeError: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

private final class ResolveRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private let samples: [FingerprintSample]
    private var nextIndex = 0
    private(set) var readCount = 0
    private(set) var sleepCount = 0

    init(samples: [FingerprintSample]) {
        self.samples = samples
    }

    func nextSample() -> HardwareIdentityReading? {
        lock.lock()
        defer { lock.unlock() }
        readCount += 1
        guard nextIndex < samples.count else { return nil }
        let sample = samples[nextIndex]
        nextIndex += 1
        guard sample.readable else { return nil }
        let serial: HardwareIdentityReading.Serial =
            sample.serial.map(HardwareIdentityReading.Serial.present) ?? .absent
        return HardwareIdentityReading(
            platformUUID: sample.platformUUID ?? "",
            serial: serial,
            modelIdentifier: sample.modelIdentifier ?? ""
        )
    }

    func recordSleep() {
        lock.lock()
        defer { lock.unlock() }
        sleepCount += 1
    }
}

private final class MutableClockBox: @unchecked Sendable {
    private let lock = NSLock()
    private var _wall: Date
    private var _uptime: TimeInterval

    init(wall: Date, uptime: TimeInterval) {
        self._wall = wall
        self._uptime = uptime
    }

    var wall: Date {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _wall
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            _wall = newValue
        }
    }

    var uptime: TimeInterval {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _uptime
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            _uptime = newValue
        }
    }
}

// MARK: - Fixture Models

private struct FingerprintFixtureFile: Decodable {
    let baselineSource: String
    let vectors: [FingerprintVector]

    enum CodingKeys: String, CodingKey {
        case baselineSource = "baseline_source"
        case vectors
    }
}

private struct FingerprintVector: Decodable {
    let name: String
    let meta: FingerprintMeta
    let baseline: FingerprintBaseline
}

private struct FingerprintMeta: Decodable {
    let op: String
    let platformUUID: String?
    let serial: String?
    let modelIdentifier: String?
    let samples: [FingerprintSample]?

    enum CodingKeys: String, CodingKey {
        case op
        case platformUUID = "platform_uuid"
        case serial
        case modelIdentifier = "model_identifier"
        case samples
    }
}

private struct FingerprintSample: Decodable {
    let readable: Bool
    let platformUUID: String?
    let serial: String?
    let modelIdentifier: String?

    enum CodingKeys: String, CodingKey {
        case readable
        case platformUUID = "platform_uuid"
        case serial
        case modelIdentifier = "model_identifier"
    }
}

private struct FingerprintBaseline: Decodable {
    let status: String?
    let fingerprint: String?
    let readCount: Int?
    let sleepCount: Int?

    enum CodingKeys: String, CodingKey {
        case status
        case fingerprint
        case readCount = "read_count"
        case sleepCount = "sleep_count"
    }
}

private struct SignatureVerifyFixtureFile: Decodable {
    let baselineSource: String
    let vectors: [SignatureVerifyVector]

    enum CodingKeys: String, CodingKey {
        case baselineSource = "baseline_source"
        case vectors
    }
}

private struct SignatureVerifyVector: Decodable {
    let name: String
    let meta: SignatureVerifyMeta
    let baseline: SignatureVerifyBaseline
}

private struct SignatureVerifyMeta: Decodable {
    let op: String
    let accountId: String
    let publicKeyHex: String
    let expectedHost: String
    let freshnessToleranceSecs: Double?
    let method: String?
    let url: String?
    let signatureHeader: String?
    let digestHeader: String?
    let dateHeader: String?
    let body: String?
    let expectedNonce: Int?
    let nowEpochSecs: Double?
    let receiptBody: String?
    let receiptDate: String?
    let receiptSignature: String?

    enum CodingKeys: String, CodingKey {
        case op
        case accountId = "account_id"
        case publicKeyHex = "public_key_hex"
        case expectedHost = "expected_host"
        case freshnessToleranceSecs = "freshness_tolerance_secs"
        case method
        case url
        case signatureHeader = "signature_header"
        case digestHeader = "digest_header"
        case dateHeader = "date_header"
        case body
        case expectedNonce = "expected_nonce"
        case nowEpochSecs = "now_epoch_secs"
        case receiptBody = "receipt_body"
        case receiptDate = "receipt_date"
        case receiptSignature = "receipt_signature"
    }
}

private struct SignatureVerifyBaseline: Decodable, Equatable {
    let valid: Bool
    let failure: String?
    let failureDetail: String?
    let serverTimeEpochSecs: Double?
    let requestTarget: String?
    let hasReceipt: Bool?

    enum CodingKeys: String, CodingKey {
        case valid
        case failure
        case failureDetail = "failure_detail"
        case serverTimeEpochSecs = "server_time_epoch_secs"
        case requestTarget = "request_target"
        case hasReceipt = "has_receipt"
    }
}

private struct TrustedClockFixtureFile: Decodable {
    let baselineSource: String
    let vectors: [TrustedClockVector]

    enum CodingKeys: String, CodingKey {
        case baselineSource = "baseline_source"
        case vectors
    }
}

private struct TrustedClockVector: Decodable {
    let name: String
    let meta: TrustedClockMeta
    let steps: [TrustedClockStep]
}

private struct TrustedClockMeta: Decodable {
    let op: String
    let toleranceSecs: Double
    let initialWallEpochSecs: Double
    let initialUptimeSecs: Double
    let initialDiskState: String
    let initialMarkEpochSecs: Double?
    let initialLastValidatedEpochSecs: Double?

    enum CodingKeys: String, CodingKey {
        case op
        case toleranceSecs = "tolerance_secs"
        case initialWallEpochSecs = "initial_wall_epoch_secs"
        case initialUptimeSecs = "initial_uptime_secs"
        case initialDiskState = "initial_disk_state"
        case initialMarkEpochSecs = "initial_mark_epoch_secs"
        case initialLastValidatedEpochSecs = "initial_last_validated_epoch_secs"
    }
}

private struct TrustedClockStep: Decodable {
    let meta: TrustedClockStepMeta
    let baseline: TrustedClockStepBaseline
}

private struct TrustedClockStepMeta: Decodable {
    let op: String
    let wallEpochSecs: Double?
    let uptimeSecs: Double?
    let serverTimeEpochSecs: Double?

    enum CodingKeys: String, CodingKey {
        case op
        case wallEpochSecs = "wall_epoch_secs"
        case uptimeSecs = "uptime_secs"
        case serverTimeEpochSecs = "server_time_epoch_secs"
    }
}

private struct TrustedClockStepBaseline: Decodable {
    let trusted: Bool?
    let dateEpochSecs: Double?
    let distrust: String?
    let persisted: Bool?
    let persistedHighWaterMarkEpochSecs: Double?

    enum CodingKeys: String, CodingKey {
        case trusted
        case dateEpochSecs = "date_epoch_secs"
        case distrust
        case persisted
        case persistedHighWaterMarkEpochSecs = "persisted_high_water_mark_epoch_secs"
    }
}

private struct FailClosedFixtureFile: Decodable {
    let baselineSource: String
    let vectors: [FailClosedVector]

    enum CodingKeys: String, CodingKey {
        case baselineSource = "baseline_source"
        case vectors
    }
}

private struct FailClosedVector: Decodable {
    let name: String
    let meta: FailClosedMeta
    let baseline: FailClosedBaseline
}

private struct FailClosedMeta: Decodable {
    let op: String
    let status: String?
    let machineReactivationPending: Bool?
    let stateExpiresAtEpochSecs: Double?
    let expiresAtEpochSecs: Double?
    let proofValidatedAtEpochSecs: Double?
    let proofExpiresAtEpochSecs: Double?
    let nowEpochSecs: Double?
    let deadlineEpochSecs: Double?
    let maxIntervalSecs: Double?
    let latch: String?
    let clockTrusted: Bool?
    let licenseFileExists: Bool?
    let operationInterrupted: Bool?
    let machineIdentityUnavailable: Bool?
    let checkUnanswered: Bool?
    let body: String?
    let queryCode: String?
    let queryPointer: String?
    let baseDelaySecs: Double?
    let multiplier: Double?
    let maxDelaySecs: Double?
    let attempt: Int?

    enum CodingKeys: String, CodingKey {
        case op
        case status
        case machineReactivationPending = "machine_reactivation_pending"
        case stateExpiresAtEpochSecs = "state_expires_at_epoch_secs"
        case expiresAtEpochSecs = "expires_at_epoch_secs"
        case proofValidatedAtEpochSecs = "proof_validated_at_epoch_secs"
        case proofExpiresAtEpochSecs = "proof_expires_at_epoch_secs"
        case nowEpochSecs = "now_epoch_secs"
        case deadlineEpochSecs = "deadline_epoch_secs"
        case maxIntervalSecs = "max_interval_secs"
        case latch
        case clockTrusted = "clock_trusted"
        case licenseFileExists = "license_file_exists"
        case operationInterrupted = "operation_interrupted"
        case machineIdentityUnavailable = "machine_identity_unavailable"
        case checkUnanswered = "check_unanswered"
        case body
        case queryCode = "query_code"
        case queryPointer = "query_pointer"
        case baseDelaySecs = "base_delay_secs"
        case multiplier
        case maxDelaySecs = "max_delay_secs"
        case attempt
    }
}

private struct FailClosedBaseline: Decodable {
    let runnable: Bool?
    let deadlineEpochSecs: Double?
    let gracePeriodSecs: Double?
    let hours: Int?
    let allowed: Bool?
    let intervalSecs: Double?
    let message: String?
    let count: Int?
    let firstCode: String?
    let firstPointer: String?
    let firstDetail: String?
    let firstTrailingLimit: Int?
    let containsCodePointer: Bool?
    let delaySecs: Double?
    let perRequestSecs: Double?
    let maxRequestsPerOperation: Int?
    let localWorkSecs: Double?
    let operationSecs: Double?

    enum CodingKeys: String, CodingKey {
        case runnable
        case deadlineEpochSecs = "deadline_epoch_secs"
        case gracePeriodSecs = "grace_period_secs"
        case hours
        case allowed
        case intervalSecs = "interval_secs"
        case message
        case count
        case firstCode = "first_code"
        case firstPointer = "first_pointer"
        case firstDetail = "first_detail"
        case firstTrailingLimit = "first_trailing_limit"
        case containsCodePointer = "contains_code_pointer"
        case delaySecs = "delay_secs"
        case perRequestSecs = "per_request_secs"
        case maxRequestsPerOperation = "max_requests_per_operation"
        case localWorkSecs = "local_work_secs"
        case operationSecs = "operation_secs"
    }
}

private struct StoreRoundtripFixtureFile: Decodable {
    let baselineSource: String
    let vectors: [StoreRoundtripVector]

    enum CodingKeys: String, CodingKey {
        case baselineSource = "baseline_source"
        case vectors
    }
}

private struct StoreRoundtripVector: Decodable {
    let name: String
    let meta: StoreRoundtripMeta
    let baseline: StoreRoundtripBaseline
}

private struct StoreRoundtripMeta: Decodable {
    let op: String
    let model: String?
    let jsonText: String?
    let supportDirExists: Bool?
    let licenseJson: String?
    let failClosedJson: String?
    let admissionJournalJson: String?

    enum CodingKeys: String, CodingKey {
        case op
        case model
        case jsonText = "json_text"
        case supportDirExists = "support_dir_exists"
        case licenseJson = "license_json"
        case failClosedJson = "fail_closed_json"
        case admissionJournalJson = "admission_journal_json"
    }
}

private struct StoreRoundtripBaseline: Decodable {
    let status: String?
    let licenseKey: String?
    let licenseId: String?
    let machineId: String?
    let expiresAtRefSecs: Double?
    let lastValidatedAtRefSecs: Double?
    let deactivationPending: Bool?
    let machineReactivationPending: Bool?
    let receiptBodyB64: String?
    let receiptDate: String?
    let receiptSignature: String?
    let reason: String?
    let engagedAtRefSecs: Double?
    let armedAtRefSecs: Double?
    let serverTimeRefSecs: Double?
    let hasInfo: Bool?
    let isServiceAllowed: Bool?
    let failureDescription: String?
    let failureDescriptionPrefix: String?
    let failureDescriptionPresent: Bool?

    enum CodingKeys: String, CodingKey {
        case status
        case licenseKey = "license_key"
        case licenseId = "license_id"
        case machineId = "machine_id"
        case expiresAtRefSecs = "expires_at_ref_secs"
        case lastValidatedAtRefSecs = "last_validated_at_ref_secs"
        case deactivationPending = "deactivation_pending"
        case machineReactivationPending = "machine_reactivation_pending"
        case receiptBodyB64 = "receipt_body_b64"
        case receiptDate = "receipt_date"
        case receiptSignature = "receipt_signature"
        case reason
        case engagedAtRefSecs = "engaged_at_ref_secs"
        case armedAtRefSecs = "armed_at_ref_secs"
        case serverTimeRefSecs = "server_time_ref_secs"
        case hasInfo = "has_info"
        case isServiceAllowed = "is_service_allowed"
        case failureDescription = "failure_description"
        case failureDescriptionPrefix = "failure_description_prefix"
        case failureDescriptionPresent = "failure_description_present"
    }
}
