// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import CryptoKit
import Foundation
import Shared

@testable import MacDNSAgent

/// Ed25519 Keygen response signer for loopback HTTP tests.
///
/// Produces `Date`, `Digest`, and `Keygen-Signature` headers matching
/// `LicenseResponseVerifier` byte-for-byte without touching the production
/// Keygen account key.
struct LoopbackKeygenSigner: Sendable {
    let publicKeyHex: String

    // Stored as raw 32-byte key material so `LoopbackKeygenSigner` is natively `Sendable`.
    private let privateKeyRaw: Data

    init() {
        let key = Curve25519.Signing.PrivateKey()
        self.privateKeyRaw = key.rawRepresentation
        self.publicKeyHex = Self.lowercaseHex(key.publicKey.rawRepresentation)
    }

    init(seed: Data) throws {
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        self.privateKeyRaw = key.rawRepresentation
        self.publicKeyHex = Self.lowercaseHex(key.publicKey.rawRepresentation)
    }

    func makeVerifier(
        accountId: String = LicenseManager.KeygenConfig.accountId,
        host: String = LicenseResponseVerifier.expectedHost
    ) -> LicenseResponseVerifier {
        LicenseResponseVerifier(
            accountId: accountId,
            publicKeyHex: publicKeyHex,
            host: host
        )
    }

    func signResponse(
        method: String,
        path: String,
        accountId: String = LicenseManager.KeygenConfig.accountId,
        host: String = LicenseResponseVerifier.expectedHost,
        date: Date = Date(),
        body: Data,
        status: Int = 200,
        extraHeaders: [String: String] = [:]
    ) -> (status: Int, headers: [String: String], body: Data) {
        let dateHeader = Self.formatHTTPDate(date)
        let digestHeader = "sha-256=" + Data(SHA256.hash(data: body)).base64EncodedString()
        let signingString = [
            "(request-target): \(method.lowercased()) \(path)",
            "host: \(host)",
            "date: \(dateHeader)",
            "digest: \(digestHeader)",
        ].joined(separator: "\n")

        let key = try! Curve25519.Signing.PrivateKey(rawRepresentation: privateKeyRaw)
        let signature = try! key.signature(for: Data(signingString.utf8))
        let signatureHeader =
            "keyid=\"\(accountId)\", algorithm=\"ed25519\", "
            + "signature=\"\(signature.base64EncodedString())\", "
            + "headers=\"(request-target) host date digest\""

        var headers: [String: String] = [:]
        var hasContentType = false
        for (key, value) in extraHeaders {
            let lower = key.lowercased()
            if lower == "date" || lower == "digest" || lower == "keygen-signature" {
                continue
            }
            if lower == "content-type" {
                hasContentType = true
            }
            headers[key] = value
        }
        if !hasContentType {
            headers["Content-Type"] = "application/vnd.api+json"
        }
        headers["Date"] = dateHeader
        headers["Digest"] = digestHeader
        headers["Keygen-Signature"] = signatureHeader

        return (status: status, headers: headers, body: body)
    }

    func makeSignedReceipt(
        method: String = "POST",
        path: String =
            "/v1/accounts/\(LicenseManager.KeygenConfig.accountId)/licenses/actions/validate-key",
        accountId: String = LicenseManager.KeygenConfig.accountId,
        host: String = LicenseResponseVerifier.expectedHost,
        date: Date = Date(),
        body: Data
    ) -> LicenseValidationReceipt {
        let signed = signResponse(
            method: method,
            path: path,
            accountId: accountId,
            host: host,
            date: date,
            body: body
        )
        return LicenseValidationReceipt(
            body: signed.body,
            date: signed.headers["Date"] ?? "",
            signature: signed.headers["Keygen-Signature"] ?? ""
        )
    }

    private static func formatHTTPDate(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss 'GMT'"
        return formatter.string(from: date)
    }

    private static func lowercaseHex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}
