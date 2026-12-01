// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import CryptoKit
import Foundation
import Shared

@testable import MacDNSAgent

/// Test-only Ed25519 Keygen response signer used by `LicenseMachineReactivationTests`.
struct LicenseTestResponseSigner: @unchecked Sendable {
    static let signedHeaders = "(request-target) host date digest"

    let accountId: String
    let privateKey: Curve25519.Signing.PrivateKey

    init(
        accountId: String = LicenseManager.KeygenConfig.accountId,
        privateKey: Curve25519.Signing.PrivateKey = Curve25519.Signing.PrivateKey()
    ) {
        self.accountId = accountId
        self.privateKey = privateKey
    }

    var publicKeyHex: String {
        privateKey.publicKey.rawRepresentation
            .map { String(format: "%02x", $0) }
            .joined()
    }

    func makeVerifier(
        host: String = LicenseTestOps.expectedHost
    ) -> LicenseResponseVerifier {
        LicenseResponseVerifier(
            accountId: accountId,
            publicKeyHex: publicKeyHex,
            host: host
        )
    }

    static func requestBody(of request: URLRequest) -> Data? {
        if let body = request.httpBody { return body }
        guard let stream = request.httpBodyStream else { return nil }
        stream.open()
        defer { stream.close() }
        var data = Data()
        let bufferSize = 4096
        var buffer = [UInt8](repeating: 0, count: bufferSize)
        while stream.hasBytesAvailable {
            let read = stream.read(&buffer, maxLength: bufferSize)
            guard read > 0 else { break }
            data.append(buffer, count: read)
        }
        return data
    }

    static func echoingRequestMeta(of request: URLRequest, into body: Data) -> Data {
        guard
            let requestBody = requestBody(of: request),
            let requestJSON = try? JSONSerialization.jsonObject(with: requestBody)
                as? [String: Any],
            var json = (try? JSONSerialization.jsonObject(with: body))
                as? [String: Any]
        else {
            return body
        }
        if let requestMeta = requestJSON["meta"] as? [String: Any],
            let nonce = requestMeta["nonce"]
        {
            var meta = json["meta"] as? [String: Any] ?? [:]
            meta["nonce"] = nonce
            if let scope = requestMeta["scope"] {
                meta["scope"] = scope
            }
            json["meta"] = meta
            return (try? JSONSerialization.data(withJSONObject: json)) ?? body
        }
        if request.httpMethod == "POST",
            request.url?.path.hasSuffix("/machines") == true,
            let requestData = requestJSON["data"] as? [String: Any],
            var responseData = json["data"] as? [String: Any]
        {
            if let reqAttrs = requestData["attributes"] as? [String: Any],
                let fingerprint = reqAttrs["fingerprint"] as? String
            {
                var respAttrs = responseData["attributes"] as? [String: Any] ?? [:]
                if respAttrs["fingerprint"] == nil {
                    respAttrs["fingerprint"] = fingerprint
                    responseData["attributes"] = respAttrs
                }
            }
            if let reqRels = requestData["relationships"] as? [String: Any],
                let reqLicense = reqRels["license"]
            {
                var respRels = responseData["relationships"] as? [String: Any] ?? [:]
                if respRels["license"] == nil {
                    respRels["license"] = reqLicense
                    responseData["relationships"] = respRels
                }
            }
            json["data"] = responseData
            return (try? JSONSerialization.data(withJSONObject: json)) ?? body
        }
        return body
    }

    static func httpDateString(for date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss 'GMT'"
        return formatter.string(from: date)
    }

    static func digest(of body: Data) -> String {
        "sha-256=" + Data(SHA256.hash(data: body)).base64EncodedString()
    }

    static func requestTarget(method: String?, url: URL?) -> String? {
        guard let method = method?.lowercased(), !method.isEmpty, let url else { return nil }
        var path = url.path.isEmpty ? "/" : url.path
        if let query = url.query, !query.isEmpty {
            path += "?\(query)"
        }
        return "\(method) \(path)"
    }

    func headers(
        for request: URLRequest,
        body: Data,
        date: Date,
        keyid: String? = nil,
        algorithm: String = "ed25519",
        signedHeaderList: String = LicenseTestResponseSigner.signedHeaders,
        signingKey: Curve25519.Signing.PrivateKey? = nil
    ) -> [String: String] {
        let url = request.url!
        let host = url.host ?? LicenseTestOps.expectedHost
        let target = Self.requestTarget(method: request.httpMethod, url: url) ?? ""
        let digest = Self.digest(of: body)
        let dateHeader = Self.httpDateString(for: date)
        let signingString = [
            "(request-target): \(target)",
            "host: \(host)",
            "date: \(dateHeader)",
            "digest: \(digest)",
        ].joined(separator: "\n")
        let key = signingKey ?? privateKey
        let signature = (try? key.signature(for: Data(signingString.utf8))) ?? Data()
        return [
            "Content-Type": "application/vnd.api+json",
            "Date": dateHeader,
            "Digest": digest,
            "Keygen-Signature":
                "keyid=\"\(keyid ?? accountId)\", algorithm=\"\(algorithm)\", "
                + "signature=\"\(signature.base64EncodedString())\", "
                + "headers=\"\(signedHeaderList)\"",
        ]
    }

    func receipt(body: String, date: Date) -> LicenseValidationReceipt {
        var request = URLRequest(
            url: URL(
                string:
                    "https://api.keygen.sh/v1/accounts/\(accountId)/licenses/actions/validate-key"
            )!
        )
        request.httpMethod = "POST"
        let payload = Data(body.utf8)
        let signed = headers(for: request, body: payload, date: date)
        return LicenseValidationReceipt(
            body: payload,
            date: signed["Date"] ?? "",
            signature: signed["Keygen-Signature"] ?? ""
        )
    }

    func response(
        for request: URLRequest,
        statusCode: Int,
        body: String,
        date: Date = Date()
    ) -> (HTTPURLResponse, Data) {
        let payload = Self.echoingRequestMeta(of: request, into: Data(body.utf8))
        let response = HTTPURLResponse(
            url: request.url!,
            statusCode: statusCode,
            httpVersion: nil,
            headerFields: headers(for: request, body: payload, date: date)
        )!
        return (response, payload)
    }

    static func unsignedResponse(
        for request: URLRequest,
        statusCode: Int,
        body: String
    ) -> (HTTPURLResponse, Data) {
        let response = HTTPURLResponse(
            url: request.url!,
            statusCode: statusCode,
            httpVersion: nil,
            headerFields: ["Content-Type": "application/vnd.api+json"]
        )!
        return (response, Data(body.utf8))
    }
}

/// Test-only helper for inspecting and seeding Rust `macdns-license` sidecar
/// files and querying Rust license ops directly in Swift E2E tests.
enum LicenseTestFailClosedReason: String {
    case stateLoadFailed
    case statePersistenceFailed
    case networkGraceExpired
}

struct LicenseTestFailClosedState {
    let reason: LicenseTestFailClosedReason
    let engagedAt: Date
}

struct LicenseTestAdmissionJournalEntry {
    let armedAt: Date
}

struct LicenseTestTrustedTimeMark {
    let serverTime: Date
}

struct LicenseTestStore {
    let path: URL

    var failClosedPath: URL {
        URL(fileURLWithPath: path.path + ".fail-closed")
    }

    var admissionJournalPath: URL {
        URL(fileURLWithPath: path.path + ".admission-journal")
    }

    var trustedTimePath: URL {
        URL(fileURLWithPath: path.path + ".trusted-time")
    }

    func save(_ state: LicenseState) -> Bool {
        guard let data = try? JSONCoding.encoder.encode(state) else { return false }
        let meta: [String: Any] = [
            "op": "store_save_license",
            "path": path.path,
            "json_b64": data.base64EncodedString(),
        ]
        if case .success(let out) = LicenseOp.run(meta),
            case .success(let saved) = LicenseOp.boolean(out, "saved", op: "store_save_license")
        {
            return saved
        }
        return false
    }

    func clearFailClosedState() -> Bool {
        let meta: [String: Any] = [
            "op": "store_clear_fail_closed",
            "path": path.path,
        ]
        if case .success(let out) = LicenseOp.run(meta),
            case .success(let cleared) = LicenseOp.boolean(
                out, "cleared", op: "store_clear_fail_closed"
            )
        {
            return cleared
        }
        return false
    }

    func saveFailClosedState(_ state: LicenseTestFailClosedState) -> Bool {
        saveFailClosed(reason: state.reason, engagedAt: state.engagedAt)
    }

    func saveFailClosed(reason: LicenseTestFailClosedReason, engagedAt: Date = Date()) -> Bool {
        let payload: [String: Any] = [
            "reason": reason.rawValue,
            "engagedAt": engagedAt.timeIntervalSinceReferenceDate,
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: payload) else { return false }
        let meta: [String: Any] = [
            "op": "store_save_fail_closed",
            "path": path.path,
            "json_b64": data.base64EncodedString(),
        ]
        if case .success(let out) = LicenseOp.run(meta),
            case .success(let saved) = LicenseOp.boolean(out, "saved", op: "store_save_fail_closed")
        {
            return saved
        }
        return false
    }

    func isFailClosedEngaged() -> Bool {
        let meta: [String: Any] = [
            "op": "store_load_fail_closed",
            "path": path.path,
        ]
        if case .success(let out) = LicenseOp.run(meta),
            case .success(let outcome) = LicenseOp.string(out, "outcome", op: "store_load_fail_closed")
        {
            return outcome == "loaded"
        }
        return false
    }

    func saveAdmissionJournal(_ entry: LicenseTestAdmissionJournalEntry) -> Bool {
        saveAdmissionJournal(armedAt: entry.armedAt)
    }

    func saveAdmissionJournal(armedAt: Date = Date()) -> Bool {
        let payload: [String: Any] = [
            "armedAt": armedAt.timeIntervalSinceReferenceDate,
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: payload) else { return false }
        let meta: [String: Any] = [
            "op": "store_save_admission_journal",
            "path": path.path,
            "json_b64": data.base64EncodedString(),
        ]
        if case .success(let out) = LicenseOp.run(meta),
            case .success(let saved) = LicenseOp.boolean(
                out, "saved", op: "store_save_admission_journal"
            )
        {
            return saved
        }
        return false
    }

    func saveTrustedTimeMark(_ mark: LicenseTestTrustedTimeMark) -> Bool {
        saveTrustedTimeMark(serverTime: mark.serverTime)
    }

    func saveTrustedTimeMark(serverTime: Date) -> Bool {
        let meta: [String: Any] = [
            "op": "store_save_trusted_time_mark",
            "path": path.path,
            "server_time_epoch_secs": serverTime.timeIntervalSince1970,
        ]
        if case .success(let out) = LicenseOp.run(meta),
            case .success(let saved) = LicenseOp.boolean(
                out, "saved", op: "store_save_trusted_time_mark"
            )
        {
            return saved
        }
        return false
    }
}

enum LicenseTestOps {
    static let expectedHost = "api.keygen.sh"
    static let gracePeriodSeconds: TimeInterval = 72 * 60 * 60
    static let serialAbsenceSamples: Int = 3
    static let serialAbsenceSampleInterval: TimeInterval = 1

    static func blockReasonMessage(
        latch: LicenseTestFailClosedReason?,
        clockTrusted: Bool,
        licenseFileExists: Bool = true,
        operationInterrupted: Bool = false,
        machineIdentityUnavailable: Bool = false,
        checkUnanswered: Bool = false
    ) -> String? {
        let op = "block_reason_message"
        let meta: [String: Any] = [
            "op": op,
            "latch": latch?.rawValue ?? NSNull(),
            "clock_trusted": clockTrusted,
            "license_file_exists": licenseFileExists,
            "operation_interrupted": operationInterrupted,
            "machine_identity_unavailable": machineIdentityUnavailable,
            "check_unanswered": checkUnanswered,
        ]
        if case .success(let data) = LicenseOp.run(meta),
            case .success(let message) = LicenseOp.nullableString(data, "message", op: op)
        {
            return message
        }
        return nil
    }

    static func fingerprint(
        platformUUID: String,
        serial: String?,
        modelIdentifier: String,
        dylib: CoreDylib = .shared
    ) -> String? {
        let op = "fingerprint_compute"
        let meta: [String: Any] = [
            "op": op,
            "platform_uuid": platformUUID,
            "serial": serial ?? NSNull(),
            "model_identifier": modelIdentifier,
        ]
        if case .success(let data) = LicenseOp.run(meta, dylib: dylib),
            case .success(let fp) = LicenseOp.nullableString(data, "fingerprint", op: op)
        {
            return fp
        }
        return nil
    }

    static func readMacOSHardwareIdentity(
        dylib: CoreDylib = .shared
    ) -> (platformUUID: String, serial: String?, modelIdentifier: String)? {
        let op = "hardware_read_macos"
        guard case .success(let data) = LicenseOp.run(["op": op], dylib: dylib),
            case .success(let readable) = LicenseOp.boolean(data, "readable", op: op),
            readable,
            case .success(let uuid?) = LicenseOp.nullableString(data, "platform_uuid", op: op),
            case .success(let model?) = LicenseOp.nullableString(data, "model_identifier", op: op),
            case .success(let serial) = LicenseOp.nullableString(data, "serial", op: op)
        else {
            return nil
        }
        return (platformUUID: uuid, serial: serial, modelIdentifier: model)
    }

    static func verifyResponse(
        verifier: LicenseResponseVerifier,
        request: URLRequest,
        response: HTTPURLResponse,
        body: Data,
        expectedNonce: Int?,
        now: Date?
    ) -> [String: Any]? {
        let meta: [String: Any] = [
            "op": "verify_response",
            "account_id": verifier.accountId,
            "public_key_hex": verifier.publicKeyHex ?? "",
            "expected_host": verifier.host ?? LicenseTestOps.expectedHost,
            "freshness_tolerance_secs": 300.0,
            "method": request.httpMethod ?? NSNull(),
            "url": request.url?.absoluteString ?? NSNull(),
            "signature_header": response.value(forHTTPHeaderField: "Keygen-Signature") ?? NSNull(),
            "digest_header": response.value(forHTTPHeaderField: "Digest") ?? NSNull(),
            "date_header": response.value(forHTTPHeaderField: "Date") ?? NSNull(),
            "body_b64": body.base64EncodedString(),
            "expected_nonce": expectedNonce ?? NSNull(),
            "now_epoch_secs": now?.timeIntervalSince1970 ?? NSNull(),
        ]
        if case .success(let data) = LicenseOp.run(meta) {
            return data
        }
        return nil
    }

    static func verifyStoredReceipt(
        verifier: LicenseResponseVerifier,
        receipt: LicenseValidationReceipt,
        method: String,
        url: URL
    ) -> [String: Any]? {
        let meta: [String: Any] = [
            "op": "verify_stored_receipt",
            "account_id": verifier.accountId,
            "public_key_hex": verifier.publicKeyHex ?? "",
            "expected_host": verifier.host ?? LicenseTestOps.expectedHost,
            "method": method,
            "url": url.absoluteString,
            "receipt_body_b64": receipt.body.base64EncodedString(),
            "receipt_date": receipt.date,
            "receipt_signature": receipt.signature,
        ]
        if case .success(let data) = LicenseOp.run(meta) {
            return data
        }
        return nil
    }
}
