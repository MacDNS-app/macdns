// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

final class LoopbackTestInfrastructureTests: XCTestCase {

    // MARK: - 1. GET/POST round-trip + recordedRequests()

    func testGetAndPostRoundTripWithJSONBodyHeadersAndQueryString() async throws {
        let server = try LoopbackHTTPTestServer { request in
            switch request.method {
            case "GET":
                let payload = Data(#"{"ok":true,"path":"\#(request.path)"}"#.utf8)
                return .reply(
                    status: 200,
                    headers: [
                        "Content-Type": "application/json",
                        "X-Echo-Method": request.method,
                    ],
                    body: payload
                )
            case "POST":
                return .reply(
                    status: 201,
                    headers: [
                        "Content-Type": "application/json",
                        "X-Echo-Header": request.headers["x-custom-token"] ?? "",
                    ],
                    body: request.body
                )
            default:
                return .reply(status: 405, headers: [:], body: Data())
            }
        }
        defer { server.stop() }

        let session = URLSession(configuration: .ephemeral)
        defer { session.invalidateAndCancel() }

        // GET with query string and custom header
        let getURL = URL(string: "\(server.baseURL.absoluteString)/v1/items?limit=10&sort=asc")!
        var getRequest = URLRequest(url: getURL)
        getRequest.httpMethod = "GET"
        getRequest.setValue("test-agent/1.0", forHTTPHeaderField: "X-Client")

        let (getData, getRawResponse) = try await session.data(for: getRequest)
        let getResponse = try XCTUnwrap(getRawResponse as? HTTPURLResponse)
        XCTAssertEqual(getResponse.statusCode, 200)
        XCTAssertEqual(getResponse.value(forHTTPHeaderField: "X-Echo-Method"), "GET")
        XCTAssertTrue(
            String(decoding: getData, as: UTF8.self).contains("/v1/items?limit=10&sort=asc")
        )

        // POST with JSON body, query string, and custom header
        let postBody = Data(#"{"license":"MACDNS-1234","meta":{"nonce":42}}"#.utf8)
        let postURL = URL(string: "\(server.baseURL.absoluteString)/v1/validate?mode=strict")!
        var postRequest = URLRequest(url: postURL)
        postRequest.httpMethod = "POST"
        postRequest.setValue("application/json", forHTTPHeaderField: "Content-Type")
        postRequest.setValue("secret-value", forHTTPHeaderField: "X-Custom-Token")
        postRequest.httpBody = postBody

        let (postData, postRawResponse) = try await session.data(for: postRequest)
        let postResponse = try XCTUnwrap(postRawResponse as? HTTPURLResponse)
        XCTAssertEqual(postResponse.statusCode, 201)
        XCTAssertEqual(postResponse.value(forHTTPHeaderField: "X-Echo-Header"), "secret-value")
        XCTAssertEqual(postData, postBody)

        // Verify recordedRequests()
        let recorded = server.recordedRequests()
        XCTAssertEqual(recorded.count, 2)

        XCTAssertEqual(recorded[0].method, "GET")
        XCTAssertEqual(recorded[0].path, "/v1/items?limit=10&sort=asc")
        XCTAssertEqual(recorded[0].headers["x-client"], "test-agent/1.0")
        XCTAssertTrue(recorded[0].body.isEmpty)

        XCTAssertEqual(recorded[1].method, "POST")
        XCTAssertEqual(recorded[1].path, "/v1/validate?mode=strict")
        XCTAssertEqual(recorded[1].headers["x-custom-token"], "secret-value")
        XCTAssertEqual(recorded[1].body, postBody)

        server.resetRecordedRequests()
        XCTAssertTrue(server.recordedRequests().isEmpty)
    }

    // MARK: - 2. Redirecting URLSession + LoopbackKeygenSigner + LicenseResponseVerifier

    func testRedirectingURLSessionVerifiesNonceBoundAndNonceLessKeygenResponses() async throws {
        let signer = LoopbackKeygenSigner()
        XCTAssertEqual(signer.publicKeyHex.count, 64)
        let verifier = signer.makeVerifier()
        let accountId = LicenseManager.KeygenConfig.accountId
        let now = Date()

        let server = try LoopbackHTTPTestServer { request in
            if request.path.hasSuffix("/licenses/actions/validate-key") {
                let requestJSON =
                    (try? JSONSerialization.jsonObject(with: request.body) as? [String: Any])
                    ?? [:]
                let requestMeta = requestJSON["meta"] as? [String: Any] ?? [:]
                let nonce = (requestMeta["nonce"] as? NSNumber)?.intValue ?? 0
                let body = Data(
                    #"{"meta":{"valid":true,"code":"VALID","nonce":\#(nonce)},"data":{"id":"lic-1"}}"#
                        .utf8
                )
                let signed = signer.signResponse(
                    method: request.method,
                    path: request.path,
                    accountId: accountId,
                    host: request.headers["host"] ?? LicenseResponseVerifier.expectedHost,
                    date: now,
                    body: body,
                    status: 200
                )
                return .reply(
                    status: signed.status,
                    headers: signed.headers,
                    body: signed.body
                )
            }

            let body = Data(#"{"data":[{"id":"mach-1"}]}"#.utf8)
            let signed = signer.signResponse(
                method: request.method,
                path: request.path,
                accountId: accountId,
                host: request.headers["host"] ?? LicenseResponseVerifier.expectedHost,
                date: now,
                body: body,
                status: 200
            )
            return .reply(status: signed.status, headers: signed.headers, body: signed.body)
        }
        defer { server.stop() }

        let session = server.makeRedirectingURLSession(timeout: 5)
        defer { session.invalidateAndCancel() }

        // A. Nonce-bound validate-key endpoint
        let nonce = Int.random(in: 1...9_007_199_254_740_991)
        let validateURL = URL(
            string:
                "https://api.keygen.sh/v1/accounts/\(accountId)/licenses/actions/validate-key"
        )!
        var validateRequest = URLRequest(url: validateURL)
        validateRequest.httpMethod = "POST"
        validateRequest.setValue("application/vnd.api+json", forHTTPHeaderField: "Content-Type")
        validateRequest.httpBody = Data(
            #"{"meta":{"key":"TEST-KEY","nonce":\#(nonce)}}"#.utf8
        )

        let (validateBody, validateRawResponse) = try await session.data(for: validateRequest)
        let validateResponse = try XCTUnwrap(validateRawResponse as? HTTPURLResponse)
        XCTAssertEqual(validateResponse.statusCode, 200)
        XCTAssertEqual(validateResponse.url, validateURL)

        let validateData = try XCTUnwrap(
            LicenseTestOps.verifyResponse(
                verifier: verifier,
                request: validateRequest,
                response: validateResponse,
                body: validateBody,
                expectedNonce: nonce,
                now: nil
            )
        )
        XCTAssertEqual(validateData["valid"] as? Bool, true)
        XCTAssertEqual(validateData["has_receipt"] as? Bool, true)
        XCTAssertEqual(
            validateData["request_target"] as? String,
            "post /v1/accounts/\(accountId)/licenses/actions/validate-key"
        )

        // B. Nonce-less GET endpoint with query string
        let machinesURL = URL(
            string: "https://api.keygen.sh/v1/accounts/\(accountId)/machines?fingerprint=abc123"
        )!
        var machinesRequest = URLRequest(url: machinesURL)
        machinesRequest.httpMethod = "GET"

        let (machinesBody, machinesRawResponse) = try await session.data(for: machinesRequest)
        let machinesResponse = try XCTUnwrap(machinesRawResponse as? HTTPURLResponse)
        XCTAssertEqual(machinesResponse.statusCode, 200)
        XCTAssertEqual(machinesResponse.url, machinesURL)

        let machinesData = try XCTUnwrap(
            LicenseTestOps.verifyResponse(
                verifier: verifier,
                request: machinesRequest,
                response: machinesResponse,
                body: machinesBody,
                expectedNonce: nil,
                now: now
            )
        )
        XCTAssertEqual(machinesData["valid"] as? Bool, true)
        XCTAssertEqual(machinesData["has_receipt"] as? Bool, false)
        XCTAssertEqual(
            machinesData["request_target"] as? String,
            "get /v1/accounts/\(accountId)/machines?fingerprint=abc123"
        )

        // Verify the server observed the original Host header and no internal routing header leaked.
        let recorded = server.recordedRequests()
        XCTAssertEqual(recorded.count, 2)
        XCTAssertEqual(recorded[0].headers["host"], "api.keygen.sh")
        XCTAssertEqual(recorded[1].headers["host"], "api.keygen.sh")
        XCTAssertNil(recorded[0].headers["x-macdns-loopback-route-token"])
    }

    func testDeterministicSeedAndSignedReceiptVerifyOffline() throws {
        let seed = Data(repeating: 0x42, count: 32)
        let signerA = try LoopbackKeygenSigner(seed: seed)
        let signerB = try LoopbackKeygenSigner(seed: seed)
        XCTAssertEqual(signerA.publicKeyHex, signerB.publicKeyHex)
        XCTAssertEqual(signerA.publicKeyHex.count, 64)

        let accountId = LicenseManager.KeygenConfig.accountId
        let receiptBody = Data(#"{"meta":{"valid":true,"code":"VALID"}}"#.utf8)
        let signedAt = Date(timeIntervalSince1970: 1_800_000_000)
        let receipt = signerA.makeSignedReceipt(date: signedAt, body: receiptBody)

        let validateURL = URL(
            string:
                "https://api.keygen.sh/v1/accounts/\(accountId)/licenses/actions/validate-key"
        )!
        let storedData = try XCTUnwrap(
            LicenseTestOps.verifyStoredReceipt(
                verifier: signerB.makeVerifier(),
                receipt: receipt,
                method: "POST",
                url: validateURL
            )
        )
        XCTAssertEqual(storedData["valid"] as? Bool, true)
        XCTAssertEqual(storedData["has_receipt"] as? Bool, true)
        let serverTime = try XCTUnwrap(storedData["server_time_epoch_secs"] as? Double)
        XCTAssertEqual(serverTime, signedAt.timeIntervalSince1970, accuracy: 1.0)
    }

    // MARK: - 3. Connection Reset

    func testResetConnectionProducesRealNetworkError() async throws {
        let server = try LoopbackHTTPTestServer { _ in
            .resetConnection
        }
        defer { server.stop() }

        let session = server.makeRedirectingURLSession(timeout: 5)
        defer { session.invalidateAndCancel() }

        let url = URL(string: "https://api.keygen.sh/v1/ping")!
        do {
            _ = try await session.data(from: url)
            XCTFail("Expected resetConnection to throw a URLError")
        } catch let error as URLError {
            XCTAssertTrue(
                error.code == .networkConnectionLost || error.code == .cannotConnectToHost,
                "Unexpected URLError code: \(error.code)"
            )
        }
    }

    // MARK: - 4. Timeout

    func testDelayExceedingTimeoutProducesTimedOutError() async throws {
        let server = try LoopbackHTTPTestServer { _ in
            .reply(
                status: 200,
                headers: ["Content-Type": "text/plain"],
                body: Data("too late".utf8),
                delaySeconds: 2.0
            )
        }
        defer { server.stop() }

        let session = server.makeRedirectingURLSession(timeout: 0.2)
        defer { session.invalidateAndCancel() }

        let url = URL(string: "https://api.keygen.sh/v1/slow")!
        do {
            _ = try await session.data(from: url)
            XCTFail("Expected slow response to time out")
        } catch let error as URLError {
            XCTAssertEqual(error.code, .timedOut)
        }
    }

    // MARK: - 5. URLProtocol Bridge & Multiple Servers Isolation

    func testURLProtocolBridgeRoutesAndConvertsResponsesAndErrors() async throws {
        let bridge = try LoopbackHTTPTestServer.makeURLProtocolBridge { request in
            if request.url?.path == "/v1/fail" {
                throw URLError(.networkConnectionLost)
            }
            let body = Data(
                #"{"host":"\#(request.url?.host ?? "")","path":"\#(request.url?.path ?? "")"}"#
                    .utf8
            )
            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: 202,
                httpVersion: "HTTP/1.1",
                headerFields: [
                    "Content-Type": "application/json",
                    "X-Bridge": "ok",
                ]
            )!
            return (response, body)
        }
        defer { bridge.stop() }

        let session = bridge.makeRedirectingURLSession(timeout: 5)
        defer { session.invalidateAndCancel() }

        let okURL = URL(string: "https://api.keygen.sh/v1/bridge-test")!
        let (data, rawResponse) = try await session.data(from: okURL)
        let response = try XCTUnwrap(rawResponse as? HTTPURLResponse)
        XCTAssertEqual(response.statusCode, 202)
        XCTAssertEqual(response.value(forHTTPHeaderField: "X-Bridge"), "ok")
        XCTAssertEqual(
            String(decoding: data, as: UTF8.self),
            #"{"host":"api.keygen.sh","path":"/v1/bridge-test"}"#
        )

        // Throwing from the bridge closure resets the connection.
        let failURL = URL(string: "https://api.keygen.sh/v1/fail")!
        do {
            _ = try await session.data(from: failURL)
            XCTFail("Expected thrown error from bridge handler to reset connection")
        } catch let error as URLError {
            XCTAssertTrue(
                error.code == .networkConnectionLost || error.code == .cannotConnectToHost
            )
        }
    }

    func testMultipleConcurrentServersRouteIndependently() async throws {
        let serverA = try LoopbackHTTPTestServer { _ in
            .reply(status: 200, headers: [:], body: Data("server-a".utf8))
        }
        let serverB = try LoopbackHTTPTestServer { _ in
            .reply(status: 200, headers: [:], body: Data("server-b".utf8))
        }
        defer {
            serverA.stop()
            serverB.stop()
        }

        let sessionA = serverA.makeRedirectingURLSession(timeout: 5)
        let sessionB = serverB.makeRedirectingURLSession(timeout: 5)
        defer {
            sessionA.invalidateAndCancel()
            sessionB.invalidateAndCancel()
        }

        let url = URL(string: "https://api.keygen.sh/v1/which")!
        async let replyA = sessionA.data(from: url)
        async let replyB = sessionB.data(from: url)

        let (dataA, _) = try await replyA
        let (dataB, _) = try await replyB

        XCTAssertEqual(String(decoding: dataA, as: UTF8.self), "server-a")
        XCTAssertEqual(String(decoding: dataB, as: UTF8.self), "server-b")
        XCTAssertEqual(serverA.recordedRequests().count, 1)
        XCTAssertEqual(serverB.recordedRequests().count, 1)
    }
}
