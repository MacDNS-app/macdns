// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

/// Thin macOS `URLSession` HTTP transport backing Rust's `KeygenHttpTransport`
/// and `CaptiveHttpTransport` traits.
///
/// Holds zero licensing or captive-portal policy rules: Rust supplies the exact
/// method, URL, headers, body, timeout, and body-size limit, and classifies the
/// returned status/headers/body. Running on macOS `URLSession` gives native
/// dynamic system proxy, `ExceptionsList`, PAC, WPAD, SOCKS, Keychain proxy
/// credentials, and HTTP 407 challenge handling.
enum MacOSURLSessionTransport {
    struct WireRequest: Decodable {
        let method: String
        let url: String
        let headers: [[String]]
        let bodyB64: String?
        let timeoutSecs: Double
        let maxBodyBytes: Int
        let truncateAtMaxBody: Bool
        let followRedirects: Bool?

        enum CodingKeys: String, CodingKey {
            case method
            case url
            case headers
            case bodyB64 = "body_b64"
            case timeoutSecs = "timeout_secs"
            case maxBodyBytes = "max_body_bytes"
            case truncateAtMaxBody = "truncate_at_max_body"
            case followRedirects = "follow_redirects"
        }
    }

    struct WireReply: Encodable {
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

        static func success(
            status: Int,
            headers: [[String]],
            body: Data,
            truncated: Bool
        ) -> WireReply {
            WireReply(
                ok: true,
                status: status,
                headers: headers,
                bodyB64: body.base64EncodedString(),
                truncated: truncated,
                errorKind: nil,
                error: nil
            )
        }

        static func failure(kind: String, message: String) -> WireReply {
            WireReply(
                ok: false,
                status: nil,
                headers: nil,
                bodyB64: nil,
                truncated: nil,
                errorKind: kind,
                error: message
            )
        }
    }

    typealias ProxyCredentialProvider = @Sendable (URLProtectionSpace) -> URLCredential?

    private final class SessionDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
        let maxBodyBytes: Int
        let truncateAtMaxBody: Bool
        let followRedirects: Bool
        let proxyCredentialProvider: ProxyCredentialProvider?
        let semaphore = DispatchSemaphore(value: 0)

        private let lock = NSLock()
        private var statusCode: Int?
        private var responseHeaders: [[String]] = []
        private var body = Data()
        private var truncatedAtCap = false
        private var bodyExceededLimit = false
        private var completed = false
        private var terminalError: Error?

        init(
            maxBodyBytes: Int,
            truncateAtMaxBody: Bool,
            followRedirects: Bool,
            proxyCredentialProvider: ProxyCredentialProvider?
        ) {
            self.maxBodyBytes = maxBodyBytes
            self.truncateAtMaxBody = truncateAtMaxBody
            self.followRedirects = followRedirects
            self.proxyCredentialProvider = proxyCredentialProvider
        }

        private func recordHTTPResponseLocked(_ httpResponse: HTTPURLResponse) {
            statusCode = httpResponse.statusCode
            var headers: [[String]] = []
            headers.reserveCapacity(httpResponse.allHeaderFields.count)
            for (rawKey, rawValue) in httpResponse.allHeaderFields {
                guard let key = rawKey as? String else { continue }
                let value = (rawValue as? String) ?? String(describing: rawValue)
                headers.append([key, value])
            }
            responseHeaders = headers
        }

        func urlSession(
            _ session: URLSession,
            task: URLSessionTask,
            willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest,
            completionHandler: @escaping (URLRequest?) -> Void
        ) {
            if followRedirects {
                completionHandler(request)
                return
            }
            // Capture the 3xx response before refusing the redirect because
            // URLSession may jump straight to didCompleteWithError(nil).
            lock.withLock {
                recordHTTPResponseLocked(response)
            }
            completionHandler(nil)
        }

        func urlSession(
            _ session: URLSession,
            task: URLSessionTask,
            didReceive challenge: URLAuthenticationChallenge,
            completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
        ) {
            // Only supply Keychain proxy credentials for proxy challenges
            // (HTTP 407 / SOCKS auth), never for origin HTTP auth challenges.
            let space = challenge.protectionSpace
            if space.isProxy(), challenge.previousFailureCount == 0 {
                if let overrideCredential = proxyCredentialProvider?(space) {
                    completionHandler(.useCredential, overrideCredential)
                    return
                }
                if let credential =
                    URLCredentialStorage.shared.defaultCredential(for: space)
                    ?? URLCredentialStorage.shared.credentials(for: space)?.values.first
                {
                    completionHandler(.useCredential, credential)
                    return
                }
            }
            completionHandler(.performDefaultHandling, nil)
        }

        func urlSession(
            _ session: URLSession,
            dataTask: URLSessionDataTask,
            didReceive response: URLResponse,
            completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
        ) {
            if let httpResponse = response as? HTTPURLResponse {
                lock.withLock {
                    recordHTTPResponseLocked(httpResponse)
                }
            }
            completionHandler(.allow)
        }

        func urlSession(
            _ session: URLSession,
            dataTask: URLSessionDataTask,
            didReceive data: Data
        ) {
            let shouldCancel: Bool = lock.withLock {
                if truncatedAtCap || bodyExceededLimit {
                    return false
                }
                if truncateAtMaxBody {
                    let remaining = maxBodyBytes - body.count
                    if remaining <= 0 {
                        truncatedAtCap = true
                        return true
                    }
                    if data.count > remaining {
                        body.append(data.prefix(remaining))
                        truncatedAtCap = true
                        return true
                    }
                    body.append(data)
                    return false
                } else {
                    if body.count + data.count > maxBodyBytes {
                        bodyExceededLimit = true
                        return true
                    }
                    body.append(data)
                    return false
                }
            }
            if shouldCancel {
                dataTask.cancel()
            }
        }

        func urlSession(
            _ session: URLSession,
            task: URLSessionTask,
            didCompleteWithError error: Error?
        ) {
            let shouldSignal: Bool = lock.withLock {
                if statusCode == nil, let httpResponse = task.response as? HTTPURLResponse {
                    recordHTTPResponseLocked(httpResponse)
                }
                guard !completed else { return false }
                completed = true
                terminalError = error
                return true
            }
            if shouldSignal {
                semaphore.signal()
            }
        }

        func snapshotReply() -> WireReply {
            lock.withLock {
                if bodyExceededLimit {
                    return .failure(
                        kind: "body_too_large",
                        message: "Response body exceeded \(maxBodyBytes) bytes"
                    )
                }
                if truncatedAtCap, let statusCode {
                    return .success(
                        status: statusCode,
                        headers: responseHeaders,
                        body: body,
                        truncated: true
                    )
                }
                if let error = terminalError {
                    return Self.classifyError(error)
                }
                guard let statusCode else {
                    return .failure(kind: "network", message: "Non-HTTP response")
                }
                return .success(
                    status: statusCode,
                    headers: responseHeaders,
                    body: body,
                    truncated: false
                )
            }
        }

        /// Maps Foundation networking errors without embedding the request URL
        /// (which may carry hardware fingerprints or license IDs in query params).
        private static func classifyError(_ error: Error) -> WireReply {
            let nsError = error as NSError
            if nsError.domain == NSURLErrorDomain {
                switch nsError.code {
                case NSURLErrorTimedOut:
                    return .failure(kind: "timeout", message: "Request timed out")
                case NSURLErrorCancelled:
                    return .failure(kind: "cancelled", message: "Request cancelled")
                case NSURLErrorHTTPTooManyRedirects:
                    return .failure(kind: "too_many_redirects", message: "Too many redirects")
                case NSURLErrorCannotFindHost, NSURLErrorDNSLookupFailed:
                    return .failure(kind: "network", message: "Could not resolve host")
                case NSURLErrorCannotConnectToHost, NSURLErrorNotConnectedToInternet,
                    NSURLErrorNetworkConnectionLost:
                    return .failure(kind: "network", message: "Could not connect to server")
                case NSURLErrorSecureConnectionFailed, NSURLErrorServerCertificateHasBadDate,
                    NSURLErrorServerCertificateUntrusted, NSURLErrorServerCertificateHasUnknownRoot,
                    NSURLErrorServerCertificateNotYetValid:
                    return .failure(kind: "network", message: "TLS handshake failed")
                default:
                    return .failure(
                        kind: "network",
                        message: "HTTP transport error (code \(nsError.code))"
                    )
                }
            }
            return .failure(kind: "network", message: "HTTP transport error")
        }
    }

    static func encodeReply(_ reply: WireReply) -> Data {
        (try? JSONEncoder().encode(reply))
            ?? Data(#"{"ok":false,"error_kind":"network","error":"Failed to encode HTTP reply"}"#.utf8)
    }

    static func perform(
        requestData: Data,
        baseSession: URLSession? = nil,
        proxyCredentialProvider: ProxyCredentialProvider? = nil,
        onSessionCreated: ((URLSession) -> Bool)? = nil,
        onSessionFinished: (() -> Void)? = nil
    ) -> Data {
        guard
            let req = try? JSONDecoder().decode(WireRequest.self, from: requestData),
            let url = URL(string: req.url),
            req.timeoutSecs.isFinite,
            req.timeoutSecs > 0,
            req.maxBodyBytes > 0
        else {
            return encodeReply(.failure(kind: "invalid_request", message: "Invalid HTTP request"))
        }

        let deadline = DispatchTime.now() + req.timeoutSecs

        var urlRequest = URLRequest(url: url)
        urlRequest.httpMethod = req.method
        urlRequest.timeoutInterval = req.timeoutSecs
        urlRequest.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        urlRequest.httpShouldHandleCookies = false

        var seenHeaderNames: Set<String> = []
        for pair in req.headers where pair.count == 2 {
            let name = pair[0]
            let value = pair[1]
            let lower = name.lowercased()
            if seenHeaderNames.insert(lower).inserted {
                urlRequest.setValue(value, forHTTPHeaderField: name)
            } else {
                urlRequest.addValue(value, forHTTPHeaderField: name)
            }
        }

        if let bodyB64 = req.bodyB64 {
            guard let decoded = Data(base64Encoded: bodyB64) else {
                return encodeReply(
                    .failure(kind: "invalid_request", message: "Invalid request body encoding")
                )
            }
            urlRequest.httpBody = decoded
        }

        let config: URLSessionConfiguration
        if let baseSession {
            config = baseSession.configuration
        } else {
            config = URLSessionConfiguration.ephemeral
            config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            config.urlCache = nil
            config.httpShouldSetCookies = false
            config.httpCookieStorage = nil
            config.httpCookieAcceptPolicy = .never
        }
        config.timeoutIntervalForRequest = req.timeoutSecs
        config.timeoutIntervalForResource = req.timeoutSecs

        let delegate = SessionDelegate(
            maxBodyBytes: req.maxBodyBytes,
            truncateAtMaxBody: req.truncateAtMaxBody,
            followRedirects: req.followRedirects ?? false,
            proxyCredentialProvider: proxyCredentialProvider
        )
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer {
            session.invalidateAndCancel()
            onSessionFinished?()
        }

        let task = session.dataTask(with: urlRequest)
        if let onSessionCreated, !onSessionCreated(session) {
            task.cancel()
            return encodeReply(.failure(kind: "cancelled", message: "Request cancelled"))
        }
        if DispatchTime.now() >= deadline {
            task.cancel()
            return encodeReply(.failure(kind: "timeout", message: "Request timed out"))
        }

        task.resume()

        let waitResult = delegate.semaphore.wait(timeout: deadline)
        if waitResult == .timedOut {
            task.cancel()
            return encodeReply(.failure(kind: "timeout", message: "Request timed out"))
        }
        return encodeReply(delegate.snapshotReply())
    }
}
