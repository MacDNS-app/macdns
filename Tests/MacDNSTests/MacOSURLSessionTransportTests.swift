// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import CryptoKit
import Darwin
import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// End-to-end tests for `MacOSURLSessionTransport` covering HTTP 200 round-trip,
/// redirect refusal, captive 64 KiB body truncation, Keygen hard body-size cap,
/// timeout without URL query secret leakage, and HTTP 407 proxy auth vs HTTP 401
/// origin non-leakage.
final class MacOSURLSessionTransportTests: XCTestCase {
    private struct DecodedReply: Decodable {
        let ok: Bool
        let status: Int?
        let headers: [[String]]?
        let bodyB64: String?
        let truncated: Bool?
        let errorKind: String?
        let error: String?

        enum CodingKeys: String, CodingKey {
            case ok
            case status
            case headers
            case bodyB64 = "body_b64"
            case truncated
            case errorKind = "error_kind"
            case error
        }
    }

    private func encodeRequest(
        method: String = "GET",
        url: String,
        headers: [[String]] = [],
        body: Data? = nil,
        timeoutSecs: Double = 3.0,
        maxBodyBytes: Int = 65_536,
        truncateAtMaxBody: Bool = false
    ) throws -> Data {
        var obj: [String: Any] = [
            "method": method,
            "url": url,
            "headers": headers,
            "timeout_secs": timeoutSecs,
            "max_body_bytes": maxBodyBytes,
            "truncate_at_max_body": truncateAtMaxBody,
        ]
        if let body {
            obj["body_b64"] = body.base64EncodedString()
        } else {
            obj["body_b64"] = NSNull()
        }
        return try JSONSerialization.data(withJSONObject: obj)
    }

    private func decodeReply(_ data: Data) throws -> DecodedReply {
        try JSONDecoder().decode(DecodedReply.self, from: data)
    }

    func testRoundTrip200StatusHeadersAndBody() throws {
        let server = try LoopbackHTTPTestServer { req in
            XCTAssertEqual(req.method, "POST")
            XCTAssertEqual(req.headers["x-custom"], "hello")
            XCTAssertEqual(String(data: req.body, encoding: .utf8), #"{"k":"v"}"#)
            return .reply(
                status: 200,
                headers: ["Content-Type": "application/json", "Keygen-Signature": "sig-123"],
                body: Data(#"{"ok":true}"#.utf8)
            )
        }
        defer { server.stop() }

        let reqData = try encodeRequest(
            method: "POST",
            url: "\(server.baseURL.absoluteString)/v1/test",
            headers: [["X-Custom", "hello"], ["Content-Type", "application/json"]],
            body: Data(#"{"k":"v"}"#.utf8)
        )
        let reply = try decodeReply(MacOSURLSessionTransport.perform(requestData: reqData))
        XCTAssertTrue(reply.ok)
        XCTAssertEqual(reply.status, 200)
        XCTAssertEqual(reply.truncated, false)
        let decodedBody = reply.bodyB64.flatMap { Data(base64Encoded: $0) }
        XCTAssertEqual(decodedBody, Data(#"{"ok":true}"#.utf8))
        let headerMap = Dictionary(
            (reply.headers ?? []).compactMap { pair -> (String, String)? in
                guard pair.count == 2 else { return nil }
                return (pair[0].lowercased(), pair[1])
            },
            uniquingKeysWith: { _, latest in latest }
        )
        XCTAssertEqual(headerMap["keygen-signature"], "sig-123")
    }

    func testSignedKeygenResponseRoundTripsThroughTransportAndVerifiesInRust() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let accountId = "01234567-89ab-cdef-0123-456789abcdef"
        let nonce = 42_424_242
        let path = "/v1/accounts/\(accountId)/licenses/actions/validate-key"
        let privateKey = Curve25519.Signing.PrivateKey()
        let publicKeyHex = privateKey.publicKey.rawRepresentation
            .map { String(format: "%02x", $0) }
            .joined()
        let now = Date()
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss 'GMT'"
        let dateHeader = formatter.string(from: now)
        let responseBody = Data(
            #"{"meta":{"valid":true,"code":"VALID","nonce":\#(nonce)},"data":{"id":"lic-1"}}"#.utf8
        )
        let digestHeader = "sha-256=" + Data(SHA256.hash(data: responseBody)).base64EncodedString()
        let signingString = [
            "(request-target): post \(path)",
            "host: api.keygen.sh",
            "date: \(dateHeader)",
            "digest: \(digestHeader)",
        ].joined(separator: "\n")
        let signatureB64 = try privateKey.signature(for: Data(signingString.utf8)).base64EncodedString()
        let signatureHeader =
            #"keyid="\#(accountId)", algorithm="ed25519", signature="\#(signatureB64)", headers="(request-target) host date digest""#

        let server = try LoopbackHTTPTestServer { req in
            XCTAssertEqual(req.method, "POST")
            XCTAssertEqual(req.path, path)
            return .reply(
                status: 200,
                headers: [
                    "Content-Type": "application/vnd.api+json",
                    "Date": dateHeader,
                    "Digest": digestHeader,
                    "Keygen-Signature": signatureHeader,
                ],
                body: responseBody
            )
        }
        defer { server.stop() }

        let reqData = try encodeRequest(
            method: "POST",
            url: "\(server.baseURL.absoluteString)\(path)",
            headers: [["Content-Type", "application/vnd.api+json"]],
            body: Data(#"{"meta":{"key":"TEST-KEY","nonce":\#(nonce)}}"#.utf8)
        )
        let reply = try decodeReply(MacOSURLSessionTransport.perform(requestData: reqData))
        XCTAssertTrue(reply.ok)
        XCTAssertEqual(reply.status, 200)
        let headerMap = Dictionary(
            (reply.headers ?? []).compactMap { pair -> (String, String)? in
                guard pair.count == 2 else { return nil }
                return (pair[0].lowercased(), pair[1])
            },
            uniquingKeysWith: { _, latest in latest }
        )

        let verifyResult = LicenseOp.run([
            "op": "verify_response",
            "account_id": accountId,
            "public_key_hex": publicKeyHex,
            "expected_host": "api.keygen.sh",
            "freshness_tolerance_secs": 300.0,
            "method": "POST",
            "url": "https://api.keygen.sh\(path)",
            "signature_header": headerMap["keygen-signature"] as Any,
            "digest_header": headerMap["digest"] as Any,
            "date_header": headerMap["date"] as Any,
            "body_b64": try XCTUnwrap(reply.bodyB64),
            "expected_nonce": nonce,
            "now_epoch_secs": now.timeIntervalSince1970,
        ])
        guard case .success(let verified) = verifyResult else {
            return XCTFail("Rust verify_response failed: \(verifyResult)")
        }
        XCTAssertEqual(
            verified["valid"] as? Bool,
            true,
            "signed response carried by MacOSURLSessionTransport must verify in Rust: \(verified)"
        )
        XCTAssertEqual(verified["has_receipt"] as? Bool, true)
    }

    func testRedirectIsNotFollowedAndReturns3xxStatus() throws {
        let requestCount = AtomicIntBox(0)
        let server = try LoopbackHTTPTestServer { req in
            _ = requestCount.increment()
            if req.path == "/hotspot-detect.html" {
                return .reply(
                    status: 302,
                    headers: ["Location": "/portal-login"],
                    body: Data()
                )
            }
            return .reply(status: 200, headers: [:], body: Data("<TITLE>Success</TITLE>".utf8))
        }
        defer { server.stop() }

        let reqData = try encodeRequest(
            url: "\(server.baseURL.absoluteString)/hotspot-detect.html",
            truncateAtMaxBody: true
        )
        let reply = try decodeReply(MacOSURLSessionTransport.perform(requestData: reqData))
        XCTAssertTrue(reply.ok)
        XCTAssertEqual(reply.status, 302)
        XCTAssertEqual(requestCount.get(), 1, "Redirect target must never be requested")
    }

    func testCaptiveTruncationCapsBodyAtLimitAndKeygenHardCapRejectsOversizedBody() throws {
        let largeBody = Data(repeating: 0x41, count: 4096)
        let server = try LoopbackHTTPTestServer { _ in
            .reply(status: 200, headers: ["Content-Type": "text/html"], body: largeBody)
        }
        defer { server.stop() }

        // Captive mode truncates cleanly at max_body_bytes.
        let captiveReq = try encodeRequest(
            url: "\(server.baseURL.absoluteString)/hotspot-detect.html",
            maxBodyBytes: 512,
            truncateAtMaxBody: true
        )
        let captiveReply = try decodeReply(MacOSURLSessionTransport.perform(requestData: captiveReq))
        XCTAssertTrue(captiveReply.ok)
        XCTAssertEqual(captiveReply.status, 200)
        XCTAssertEqual(captiveReply.truncated, true)
        let captiveBody = captiveReply.bodyB64.flatMap { Data(base64Encoded: $0) }
        XCTAssertEqual(captiveBody?.count, 512)

        // Keygen mode fails closed when body exceeds max_body_bytes.
        let keygenReq = try encodeRequest(
            url: "\(server.baseURL.absoluteString)/v1/validate",
            maxBodyBytes: 512,
            truncateAtMaxBody: false
        )
        let keygenReply = try decodeReply(MacOSURLSessionTransport.perform(requestData: keygenReq))
        XCTAssertFalse(keygenReply.ok)
        XCTAssertEqual(keygenReply.errorKind, "body_too_large")
    }

    func testTimeoutCancelsWithinBudgetWithoutLeakingQuerySecrets() throws {
        let server = try LoopbackHTTPTestServer { _ in
            .reply(status: 200, headers: [:], body: Data("slow".utf8), delaySeconds: 5.0)
        }
        defer { server.stop() }

        let reqData = try encodeRequest(
            url: "\(server.baseURL.absoluteString)/machines?fingerprint=SECRET_FP_999&license=SECRET_LIC_888",
            timeoutSecs: 0.2
        )
        let started = Date()
        let reply = try decodeReply(MacOSURLSessionTransport.perform(requestData: reqData))
        let elapsed = Date().timeIntervalSince(started)

        XCTAssertFalse(reply.ok)
        XCTAssertEqual(reply.errorKind, "timeout")
        XCTAssertLessThan(
            elapsed,
            0.65,
            "Transport must enforce the requested deadline without extra slack (elapsed=\(elapsed)s)"
        )
        let message = reply.error ?? ""
        XCTAssertFalse(message.contains("SECRET_FP_999"), "Leaked fingerprint: \(message)")
        XCTAssertFalse(message.contains("SECRET_LIC_888"), "Leaked license ID: \(message)")
    }

    func testProxy407ChallengeUsesProxyCredentialsAndOrigin401DoesNotLeakThem() throws {
        let expectedAuth = "Basic " + Data("alice:s3cr3t".utf8).base64EncodedString()
        let proxyAttempts = AtomicIntBox(0)
        let proxySawValidAuth = AtomicIntBox(0)
        let challengeSawProxySpace = AtomicIntBox(0)

        let proxyServer = try LoopbackHTTPTestServer { req in
            _ = proxyAttempts.increment()
            if req.headers["proxy-authorization"] == expectedAuth {
                _ = proxySawValidAuth.increment()
                return .reply(
                    status: 200,
                    headers: [:],
                    body: Data()
                )
            }
            return .reply(
                status: 407,
                headers: ["Proxy-Authenticate": #"Basic realm="CorpProxy""#],
                body: Data()
            )
        }
        defer { proxyServer.stop() }

        let proxyConfig = URLSessionConfiguration.ephemeral
        proxyConfig.connectionProxyDictionary = [
            kCFNetworkProxiesHTTPSEnable as String: 1,
            kCFNetworkProxiesHTTPSProxy as String: "127.0.0.1",
            kCFNetworkProxiesHTTPSPort as String: Int(proxyServer.port),
            kCFNetworkProxiesHTTPEnable as String: 1,
            kCFNetworkProxiesHTTPProxy as String: "127.0.0.1",
            kCFNetworkProxiesHTTPPort as String: Int(proxyServer.port),
        ]
        let proxySession = URLSession(configuration: proxyConfig)
        defer { proxySession.invalidateAndCancel() }

        let proxyReq = try encodeRequest(
            url: "https://api.keygen.sh/v1/test",
            timeoutSecs: 5.0,
            truncateAtMaxBody: false
        )
        let proxyReply = try decodeReply(
            MacOSURLSessionTransport.perform(
                requestData: proxyReq,
                baseSession: proxySession,
                proxyCredentialProvider: { space in
                    if space.isProxy() {
                        _ = challengeSawProxySpace.increment()
                    }
                    return URLCredential(user: "alice", password: "s3cr3t", persistence: .none)
                }
            )
        )
        XCTAssertGreaterThanOrEqual(
            challengeSawProxySpace.get(),
            1,
            "HTTPS CONNECT 407 must invoke the proxy authentication challenge handler"
        )
        XCTAssertGreaterThanOrEqual(
            proxySawValidAuth.get(),
            1,
            "URLSession must retry CONNECT with Proxy-Authorization after receiving 407 credentials"
        )
        XCTAssertGreaterThanOrEqual(proxyAttempts.get(), 2)
        // Tunnel closes immediately without TLS termination, producing a sanitized network error.
        XCTAssertFalse(proxyReply.ok)
        XCTAssertEqual(proxyReply.errorKind, "network")
        XCTAssertFalse((proxyReply.error ?? "").contains("api.keygen.sh"))

        // Origin HTTP 401 must never receive proxy credentials.
        let originSawAuth = AtomicIntBox(0)
        let originServer = try LoopbackHTTPTestServer { req in
            if req.headers["authorization"] != nil {
                _ = originSawAuth.increment()
            }
            return .reply(
                status: 401,
                headers: ["WWW-Authenticate": #"Basic realm="UntrustedPortal""#],
                body: Data("auth required".utf8)
            )
        }
        defer { originServer.stop() }

        let originReq = try encodeRequest(
            url: "\(originServer.baseURL.absoluteString)/hotspot-detect.html",
            timeoutSecs: 3.0,
            truncateAtMaxBody: true
        )
        let originReply = try decodeReply(
            MacOSURLSessionTransport.perform(
                requestData: originReq,
                proxyCredentialProvider: { _ in
                    XCTFail("Proxy credential provider must never be called for non-proxy 401 challenges")
                    return URLCredential(user: "alice", password: "s3cr3t", persistence: .none)
                }
            )
        )
        XCTAssertTrue(originReply.ok)
        XCTAssertEqual(originReply.status, 401)
        XCTAssertEqual(originSawAuth.get(), 0)
    }
}

private final class AtomicIntBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Int

    init(_ initial: Int) {
        self.value = initial
    }

    func get() -> Int {
        lock.withLock { value }
    }

    @discardableResult
    func increment() -> Int {
        lock.withLock {
            value += 1
            return value
        }
    }
}
