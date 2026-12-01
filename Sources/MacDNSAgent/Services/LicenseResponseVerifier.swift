// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import CryptoKit
import Foundation
import Shared

// MARK: - Keygen account verify key

/// Ed25519 verify key of the Keygen account, hex-encoded (32 bytes / 64 hex chars).
///
/// Public by design and pinned in the binary, because it is what stops an
/// on-path proxy from forging an "active license" response. It is bound to the
/// account in `LicenseManager.KeygenConfig.accountId`, so pointing the agent at
/// a different account requires replacing this value too.
///
/// A value that does not decode to a valid 32-byte key makes
/// `LicenseResponseVerifier` report `verifyKeyNotConfigured` for every response,
/// so nothing is ever authoritative, no verdict is persisted as terminal and the
/// fail-closed latch can never be cleared.
enum KeygenVerifyKey {
    static let accountPublicKeyHex =
        "c75b0a46d210204b8d34284bebed270a90b2592daf930b530a53e47ccaeec7c1"

    static func publicKey(
        hex: String = accountPublicKeyHex
    ) -> Curve25519.Signing.PublicKey? {
        guard
            let raw = Data(licenseHexEncoded: hex),
            raw.count == 32,
            let key = try? Curve25519.Signing.PublicKey(rawRepresentation: raw)
        else {
            return nil
        }
        return key
    }
}

// MARK: - Authoritative evidence

/// Cryptographic proof that a license API response really came from the Keygen
/// account: response signature, body digest, signed request target, signed
/// server date freshness and, where the endpoint supports it, the validation
/// nonce were all verified.
///
/// Only `LicenseResponseVerifier` can build one. The initializer is private to
/// this file. Every durable authoritative license transition requires this
/// value, so a forged or unverified response can never clear the fail-closed
/// latch nor persist a terminal verdict.
struct AuthoritativeEvidence: Equatable, Sendable {
    /// Signed server time taken from the verified `Date` header.
    let serverTime: Date
    /// Signed request target the response was bound to.
    let requestTarget: String
    /// The answer itself, when it is bound to a nonce. `validate-key` is the
    /// only endpoint that echoes one, so only its answers can be stored and
    /// verified again offline.
    let receipt: LicenseValidationReceipt?

    fileprivate init(
        serverTime: Date,
        requestTarget: String,
        receipt: LicenseValidationReceipt?
    ) {
        self.serverTime = serverTime
        self.requestTarget = requestTarget
        self.receipt = receipt
    }
}

// MARK: - Failures

/// Why a license API response could not be trusted. Every case is a
/// transport or protocol failure, retryable and never authoritative.
enum LicenseResponseVerificationFailure: Error, Equatable, Sendable,
    CustomStringConvertible
{
    case verifyKeyNotConfigured
    case unexpectedHost(String)
    case malformedRequestTarget
    case missingSignatureHeader
    case malformedSignatureHeader
    case unsupportedAlgorithm(String)
    case keyIdMismatch
    case signedHeadersMismatch(String)
    case missingDigestHeader
    case digestMismatch
    case missingDateHeader
    case malformedDateHeader
    case staleResponse
    case freshnessUnverifiable
    case signatureMismatch
    case nonceMismatch

    var description: String {
        switch self {
        case .verifyKeyNotConfigured:
            return "Keygen account verify key is not configured"
        case .unexpectedHost(let host):
            return "Unexpected license API host: \(host)"
        case .malformedRequestTarget:
            return "License response has no usable request target"
        case .missingSignatureHeader:
            return "License response is unsigned"
        case .malformedSignatureHeader:
            return "License response signature header is malformed"
        case .unsupportedAlgorithm(let algorithm):
            return "Unsupported license response signature algorithm: \(algorithm)"
        case .keyIdMismatch:
            return "License response was signed for another Keygen account"
        case .signedHeadersMismatch(let headers):
            return "License response signed unexpected headers: \(headers)"
        case .missingDigestHeader:
            return "License response has no body digest"
        case .digestMismatch:
            return "License response body does not match its digest"
        case .missingDateHeader:
            return "License response has no date"
        case .malformedDateHeader:
            return "License response date is malformed"
        case .staleResponse:
            return "License response is outside the accepted freshness window"
        case .freshnessUnverifiable:
            return
                "License response freshness cannot be verified: the local clock is not trusted and the response carries no nonce"
        case .signatureMismatch:
            return "License response signature is invalid"
        case .nonceMismatch:
            return "License response replayed a stale validation nonce"
        }
    }
}

// MARK: - Verifier

/// Verifies Keygen response signatures before any response body is interpreted.
///
/// Keygen signs responses following the draft HTTP signatures specification:
/// `Keygen-Signature: keyid="<account>", algorithm="ed25519",
/// signature="<base64>", headers="(request-target) host date digest"` over
///
///     (request-target): <lowercased method> <path>[?<query>]
///     host: <host>
///     date: <Date header>
///     digest: <Digest header>
///
/// joined by `\n` with no trailing newline, where `Digest` is
/// `sha-256=<base64(sha256(body))>` computed over the raw bytes before JSON
/// decoding.
struct LicenseResponseVerifier: Sendable {
    static let signedHeaders = "(request-target) host date digest"
    static let defaultFreshnessTolerance: TimeInterval = 5 * 60
    static let expectedHost = "api.keygen.sh"

    private let publicKey: Curve25519.Signing.PublicKey?
    let publicKeyHex: String
    let accountId: String
    let host: String
    private let freshnessTolerance: TimeInterval
    private let dylib: CoreDylib

    init(
        accountId: String,
        publicKeyHex: String = KeygenVerifyKey.accountPublicKeyHex,
        host: String = LicenseResponseVerifier.expectedHost,
        freshnessTolerance: TimeInterval = LicenseResponseVerifier
            .defaultFreshnessTolerance,
        dylib: CoreDylib = .shared
    ) {
        self.publicKey = KeygenVerifyKey.publicKey(hex: publicKeyHex)
        self.publicKeyHex = publicKeyHex
        self.accountId = accountId
        self.host = host
        self.freshnessTolerance = freshnessTolerance
        self.dylib = dylib
    }

    var isConfigured: Bool { publicKey != nil }

    /// Generates a fresh validation nonce. Bounded to 2^53-1 so it survives any
    /// JSON number round-trip on the server side.
    static func makeNonce() -> Int {
        Int.random(in: 1...9_007_199_254_740_991)
    }

    /// Verifies a response against `now`, the caller's *trusted* instant.
    ///
    /// A response bound to a fresh `expectedNonce`, which the signed body
    /// echoes, answers this request and cannot be a captured reply, so it is
    /// fresh by construction and skips the time window. A wrong local clock
    /// therefore never blocks it. Every nonce-less response must fall within
    /// `freshnessTolerance` of `now`.
    ///
    /// `now` is nil when the trusted-clock layer refused to produce one, i.e. it
    /// positively detected a clock rollback. Freshness is then unverifiable, and
    /// the untrusted wall clock must never be substituted for it, because a response
    /// captured at the rolled-back instant would replay cleanly. Every
    /// nonce-less response is refused in that case.
    func verify(
        request: URLRequest,
        response: HTTPURLResponse,
        body: Data,
        expectedNonce: Int?,
        now: Date?
    ) -> Result<AuthoritativeEvidence, LicenseResponseVerificationFailure> {
        let signatureHeader = response.value(forHTTPHeaderField: "Keygen-Signature")
        let digestHeader = response.value(forHTTPHeaderField: "Digest")
        let dateHeader = response.value(forHTTPHeaderField: "Date")
        let op = "verify_response"
        // Bound to the request we made, never to `response.url`. A redirected
        // or spoofed response URL must not choose which request target the
        // signature is checked against.
        let meta: [String: Any] = [
            "op": op,
            "account_id": accountId,
            "public_key_hex": publicKeyHex,
            "expected_host": host,
            "freshness_tolerance_secs": freshnessTolerance,
            "method": request.httpMethod ?? NSNull(),
            "url": request.url?.absoluteString ?? NSNull(),
            "signature_header": signatureHeader ?? NSNull(),
            "digest_header": digestHeader ?? NSNull(),
            "date_header": dateHeader ?? NSNull(),
            "body_b64": body.base64EncodedString(),
            "expected_nonce": expectedNonce ?? NSNull(),
            "now_epoch_secs": now?.timeIntervalSince1970 ?? NSNull(),
        ]
        guard case .success(let data) = LicenseOp.run(meta, dylib: dylib) else {
            return .failure(.signatureMismatch)
        }
        return Self.decodeVerificationResult(
            data,
            op: op,
            body: body,
            dateHeader: dateHeader,
            signatureHeader: signatureHeader
        )
    }

    /// Verifies a stored answer against the request it must have answered.
    ///
    /// Nothing here judges its age. The caller reads it from the signed date
    /// in the evidence.
    func verify(
        stored receipt: LicenseValidationReceipt,
        method: String,
        url: URL
    ) -> Result<AuthoritativeEvidence, LicenseResponseVerificationFailure> {
        let op = "verify_stored_receipt"
        let meta: [String: Any] = [
            "op": op,
            "account_id": accountId,
            "public_key_hex": publicKeyHex,
            "expected_host": host,
            "method": method,
            "url": url.absoluteString,
            "receipt_body_b64": receipt.body.base64EncodedString(),
            "receipt_date": receipt.date,
            "receipt_signature": receipt.signature,
        ]
        guard case .success(let data) = LicenseOp.run(meta, dylib: dylib) else {
            return .failure(.signatureMismatch)
        }
        return Self.decodeVerificationResult(
            data,
            op: op,
            body: receipt.body,
            dateHeader: receipt.date,
            signatureHeader: receipt.signature
        )
    }

    private static func decodeVerificationResult(
        _ data: [String: Any],
        op: String,
        body: Data,
        dateHeader: String?,
        signatureHeader: String?
    ) -> Result<AuthoritativeEvidence, LicenseResponseVerificationFailure> {
        guard case .success(let valid) = LicenseOp.boolean(data, "valid", op: op) else {
            return .failure(.signatureMismatch)
        }
        if valid {
            guard
                case .success(let serverTimeSecs) = LicenseOp.double(
                    data,
                    "server_time_epoch_secs",
                    op: op
                ),
                case .success(let requestTarget) = LicenseOp.string(
                    data,
                    "request_target",
                    op: op
                ),
                case .success(let hasReceipt) = LicenseOp.boolean(
                    data,
                    "has_receipt",
                    op: op
                )
            else {
                return .failure(.signatureMismatch)
            }
            let receipt: LicenseValidationReceipt?
            if hasReceipt {
                guard let dateHeader, let signatureHeader else {
                    return .failure(.signatureMismatch)
                }
                receipt = LicenseValidationReceipt(
                    body: body,
                    date: dateHeader,
                    signature: signatureHeader
                )
            } else {
                receipt = nil
            }
            return .success(
                AuthoritativeEvidence(
                    serverTime: Date(timeIntervalSince1970: serverTimeSecs),
                    requestTarget: requestTarget,
                    receipt: receipt
                )
            )
        }

        let failureTag: String? =
            if case .success(let tag) = LicenseOp.nullableString(data, "failure", op: op) {
                tag
            } else {
                nil
            }
        let failureDetail: String? =
            if case .success(let detail) = LicenseOp.nullableString(
                data,
                "failure_detail",
                op: op
            ) {
                detail
            } else {
                nil
            }
        return .failure(mapFailure(tag: failureTag, detail: failureDetail))
    }

    private static func mapFailure(
        tag: String?,
        detail: String?
    ) -> LicenseResponseVerificationFailure {
        switch tag {
        case "verify_key_not_configured":
            return .verifyKeyNotConfigured
        case "unexpected_host":
            return .unexpectedHost(detail ?? "")
        case "malformed_request_target":
            return .malformedRequestTarget
        case "missing_signature_header":
            return .missingSignatureHeader
        case "malformed_signature_header":
            return .malformedSignatureHeader
        case "unsupported_algorithm":
            return .unsupportedAlgorithm(detail ?? "")
        case "key_id_mismatch":
            return .keyIdMismatch
        case "signed_headers_mismatch":
            return .signedHeadersMismatch(detail ?? "")
        case "missing_digest_header":
            return .missingDigestHeader
        case "digest_mismatch":
            return .digestMismatch
        case "missing_date_header":
            return .missingDateHeader
        case "malformed_date_header":
            return .malformedDateHeader
        case "stale_response":
            return .staleResponse
        case "freshness_unverifiable":
            return .freshnessUnverifiable
        case "signature_mismatch":
            return .signatureMismatch
        case "nonce_mismatch":
            return .nonceMismatch
        default:
            return .signatureMismatch
        }
    }

    // MARK: - Signing data

    static func digest(of body: Data) -> String {
        "sha-256=" + Data(SHA256.hash(data: body)).base64EncodedString()
    }

    static func requestTarget(method: String?, url: URL) -> String? {
        guard
            let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
            !components.percentEncodedPath.isEmpty
        else {
            return nil
        }
        let target: String
        if let query = components.percentEncodedQuery, !query.isEmpty {
            target = "\(components.percentEncodedPath)?\(query)"
        } else {
            target = components.percentEncodedPath
        }
        return "\((method ?? "GET").lowercased()) \(target)"
    }
}

// MARK: - Hex decoding

extension Data {
    fileprivate init?(licenseHexEncoded hex: String) {
        guard hex.count % 2 == 0 else { return nil }
        var bytes = [UInt8]()
        bytes.reserveCapacity(hex.count / 2)
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
            bytes.append(byte)
            index = next
        }
        self = Data(bytes)
    }
}
