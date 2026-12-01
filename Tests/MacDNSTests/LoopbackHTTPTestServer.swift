// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation
import Shared

@testable import MacDNSAgent

// MARK: - Request & Response Types

struct LoopbackHTTPRequest: Sendable {
    let method: String
    let path: String
    let headers: [String: String]
    let body: Data
}

enum LoopbackHTTPResponseAction: Sendable {
    case reply(status: Int, headers: [String: String], body: Data, delaySeconds: TimeInterval = 0)
    case resetConnection
}

// MARK: - Loopback HTTP/1.1 Test Server

/// Minimal real-TCP HTTP/1.1 server bound to `127.0.0.1:0` for license and
/// network integration tests.
final class LoopbackHTTPTestServer: @unchecked Sendable {
    enum ServerError: Error {
        case socketFailed(Int32)
        case bindFailed(Int32)
        case getsocknameFailed(Int32)
        case listenFailed(Int32)
    }

    let port: UInt16

    var baseURL: URL {
        URL(string: "http://127.0.0.1:\(port)")!
    }

    private let serverID = UUID()
    private let lock = NSLock()
    private let stopCondition = NSCondition()
    private var listenFD: Int32
    private var isStopped = false
    private var activeClientFDs: Set<Int32> = []
    private var handler: @Sendable (LoopbackHTTPRequest) -> LoopbackHTTPResponseAction
    private var requests: [LoopbackHTTPRequest] = []
    private let acceptQueue: DispatchQueue
    private let connectionQueue: DispatchQueue

    init(
        handler: @escaping @Sendable (LoopbackHTTPRequest) -> LoopbackHTTPResponseAction
    ) throws {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else {
            throw ServerError.socketFailed(errno)
        }

        var reuseAddr: Int32 = 1
        _ = setsockopt(
            fd,
            SOL_SOCKET,
            SO_REUSEADDR,
            &reuseAddr,
            socklen_t(MemoryLayout<Int32>.size)
        )
        var noSigPipe: Int32 = 1
        _ = setsockopt(
            fd,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            &noSigPipe,
            socklen_t(MemoryLayout<Int32>.size)
        )

        var bindAddress = sockaddr_in()
        bindAddress.sin_family = sa_family_t(AF_INET)
        bindAddress.sin_len = __uint8_t(MemoryLayout<sockaddr_in>.size)
        bindAddress.sin_port = 0
        _ = inet_pton(AF_INET, "127.0.0.1", &bindAddress.sin_addr)

        let bound = withUnsafePointer(to: &bindAddress) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0 else {
            let err = errno
            Darwin.close(fd)
            throw ServerError.bindFailed(err)
        }

        var boundAddress = sockaddr_in()
        var addressLength = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &boundAddress) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(fd, $0, &addressLength)
            }
        }
        guard named == 0 else {
            let err = errno
            Darwin.close(fd)
            throw ServerError.getsocknameFailed(err)
        }

        guard Darwin.listen(fd, 128) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw ServerError.listenFailed(err)
        }

        self.listenFD = fd
        self.port = UInt16(bigEndian: boundAddress.sin_port)
        self.handler = handler
        self.acceptQueue = DispatchQueue(
            label: "macdns.test.loopback-http.accept.\(self.port)"
        )
        self.connectionQueue = DispatchQueue(
            label: "macdns.test.loopback-http.conn.\(self.port)",
            attributes: .concurrent
        )

        self.acceptQueue.async { [weak self] in
            self?.runAcceptLoop()
        }
    }

    deinit {
        stop()
        LoopbackRedirectRegistry.shared.removeRoutes(for: serverID)
    }

    func setHandler(
        _ handler: @escaping @Sendable (LoopbackHTTPRequest) -> LoopbackHTTPResponseAction
    ) {
        lock.lock()
        self.handler = handler
        lock.unlock()
    }

    func recordedRequests() -> [LoopbackHTTPRequest] {
        lock.lock()
        defer { lock.unlock() }
        return requests
    }

    func resetRecordedRequests() {
        lock.lock()
        requests.removeAll()
        lock.unlock()
    }

    func stop() {
        let fdToClose: Int32
        let clientsToShutdown: [Int32]

        lock.lock()
        if isStopped {
            lock.unlock()
            return
        }
        isStopped = true
        fdToClose = listenFD
        listenFD = -1
        clientsToShutdown = Array(activeClientFDs)
        lock.unlock()

        stopCondition.lock()
        stopCondition.broadcast()
        stopCondition.unlock()

        if fdToClose >= 0 {
            _ = Darwin.shutdown(fdToClose, SHUT_RDWR)
            Darwin.close(fdToClose)
        }
        for clientFD in clientsToShutdown {
            _ = Darwin.shutdown(clientFD, SHUT_RDWR)
        }
    }

    func makeRedirectingURLSession(
        timeout: TimeInterval = LicenseRequestBudget.perRequest
    ) -> URLSession {
        let token = LoopbackRedirectRegistry.shared.register(
            serverID: serverID,
            port: port,
            timeout: timeout
        )
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [LoopbackRedirectingURLProtocol.self]
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.urlCache = nil
        config.httpAdditionalHeaders = [
            LoopbackRedirectingURLProtocol.routeTokenHeader: token,
            LoopbackRedirectingURLProtocol.baseURLHeader: baseURL.absoluteString,
        ]
        return URLSession(configuration: config)
    }

    static func makeURLProtocolBridge(
        handler: @escaping @Sendable (URLRequest) throws -> (HTTPURLResponse, Data)
    ) throws -> LoopbackHTTPTestServer {
        try LoopbackHTTPTestServer { request in
            let rawHost = request.headers["host"]?.trimmingCharacters(in: .whitespacesAndNewlines)
            let isLoopbackHost =
                rawHost == nil
                || rawHost!.isEmpty
                || rawHost!.hasPrefix("127.0.0.1")
                || rawHost!.hasPrefix("localhost")
                || rawHost!.hasPrefix("[::1]")
            let host = isLoopbackHost ? LicenseResponseVerifier.expectedHost : rawHost!
            let url =
                URL(string: "https://\(host)\(request.path)")
                ?? URL(
                    string: "https://\(LicenseResponseVerifier.expectedHost)\(request.path)"
                )!

            var urlRequest = URLRequest(url: url)
            urlRequest.httpMethod = request.method
            for (key, value) in request.headers {
                if key == "host" {
                    urlRequest.setValue(host, forHTTPHeaderField: "Host")
                } else {
                    urlRequest.setValue(value, forHTTPHeaderField: key)
                }
            }
            if !request.body.isEmpty {
                urlRequest.httpBody = request.body
            }

            do {
                let (response, data) = try handler(urlRequest)
                var responseHeaders: [String: String] = [:]
                for (key, value) in response.allHeaderFields {
                    responseHeaders[String(describing: key)] = String(describing: value)
                }
                return .reply(
                    status: response.statusCode,
                    headers: responseHeaders,
                    body: data
                )
            } catch {
                return .resetConnection
            }
        }
    }

    // MARK: - Accept & Connection Handling

    private func runAcceptLoop() {
        while true {
            let currentListenFD: Int32 = {
                lock.lock()
                defer { lock.unlock() }
                return isStopped ? -1 : listenFD
            }()
            guard currentListenFD >= 0 else { return }

            var clientAddress = sockaddr_in()
            var clientLength = socklen_t(MemoryLayout<sockaddr_in>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddress) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.accept(currentListenFD, $0, &clientLength)
                }
            }

            if clientFD < 0 {
                let err = errno
                if err == EINTR { continue }
                if serverIsStopped() { return }
                if err == EBADF || err == EINVAL { return }
                continue
            }

            var noSigPipe: Int32 = 1
            _ = setsockopt(
                clientFD,
                SOL_SOCKET,
                SO_NOSIGPIPE,
                &noSigPipe,
                socklen_t(MemoryLayout<Int32>.size)
            )
            var rcvTimeout = timeval(tv_sec: 30, tv_usec: 0)
            _ = setsockopt(
                clientFD,
                SOL_SOCKET,
                SO_RCVTIMEO,
                &rcvTimeout,
                socklen_t(MemoryLayout<timeval>.size)
            )

            lock.lock()
            if isStopped {
                lock.unlock()
                Darwin.close(clientFD)
                return
            }
            activeClientFDs.insert(clientFD)
            lock.unlock()

            connectionQueue.async { [weak self] in
                self?.handleConnection(clientFD)
            }
        }
    }

    private func handleConnection(_ clientFD: Int32) {
        defer {
            lock.lock()
            activeClientFDs.remove(clientFD)
            lock.unlock()
            Darwin.close(clientFD)
        }

        guard let request = readHTTPRequest(from: clientFD) else {
            return
        }

        let currentHandler: @Sendable (LoopbackHTTPRequest) -> LoopbackHTTPResponseAction = {
            lock.lock()
            defer { lock.unlock() }
            requests.append(request)
            return handler
        }()

        let action = currentHandler(request)
        switch action {
        case .resetConnection:
            var resetLinger = linger(l_onoff: 1, l_linger: 0)
            _ = setsockopt(
                clientFD,
                SOL_SOCKET,
                SO_LINGER,
                &resetLinger,
                socklen_t(MemoryLayout<linger>.size)
            )
            // defer closes clientFD immediately, emitting TCP RST.
            return

        case .reply(let status, let headers, let body, let delaySeconds):
            if delaySeconds > 0 {
                if !waitInterruptibly(seconds: delaySeconds) {
                    return
                }
            }
            let wireResponse = serializeHTTPResponse(
                status: status,
                headers: headers,
                body: body
            )
            _ = sendAll(wireResponse, to: clientFD)
        }
    }

    private func serverIsStopped() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return isStopped
    }

    /// Waits for `seconds` unless `stop()` is called first. Returns `true` if
    /// the full delay elapsed, `false` if interrupted by shutdown.
    private func waitInterruptibly(seconds: TimeInterval) -> Bool {
        let deadline = Date(timeIntervalSinceNow: seconds)
        stopCondition.lock()
        defer { stopCondition.unlock() }
        while !serverIsStopped() {
            if Date() >= deadline {
                return true
            }
            _ = stopCondition.wait(until: deadline)
        }
        return false
    }

    // MARK: - HTTP/1.1 Wire Parsing & Serialization

    private func readHTTPRequest(from fd: Int32) -> LoopbackHTTPRequest? {
        var buffer = Data()
        let delimiter = Data([0x0D, 0x0A, 0x0D, 0x0A])  // \r\n\r\n

        var headerEndRange: Range<Data.Index>?
        while headerEndRange == nil {
            if serverIsStopped() { return nil }
            guard let chunk = recvChunk(from: fd) else { return nil }
            buffer.append(chunk)
            headerEndRange = buffer.range(of: delimiter)
        }

        guard let endRange = headerEndRange else { return nil }
        let headerData = buffer[..<endRange.lowerBound]
        var remaining = Data(buffer[endRange.upperBound...])

        guard let headerString = String(data: headerData, encoding: .utf8) else {
            return nil
        }
        let lines = headerString.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else { return nil }

        let parts = requestLine.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        guard parts.count >= 2 else { return nil }
        let method = String(parts[0])
        let path = String(parts[1])

        var headers: [String: String] = [:]
        for line in lines.dropFirst() where !line.isEmpty {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            if let existing = headers[key] {
                headers[key] = "\(existing), \(value)"
            } else {
                headers[key] = value
            }
        }

        let body: Data
        if let transferEncoding = headers["transfer-encoding"]?.lowercased(),
            transferEncoding.contains("chunked")
        {
            guard let decoded = readChunkedBody(from: fd, initialBuffer: remaining) else {
                return nil
            }
            body = decoded
        } else if let contentLengthValue = headers["content-length"],
            let contentLength = Int(contentLengthValue),
            contentLength > 0
        {
            while remaining.count < contentLength {
                if serverIsStopped() { return nil }
                guard let chunk = recvChunk(from: fd) else { return nil }
                remaining.append(chunk)
            }
            body = Data(remaining.prefix(contentLength))
        } else {
            body = Data()
        }

        return LoopbackHTTPRequest(
            method: method,
            path: path,
            headers: headers,
            body: body
        )
    }

    private func readChunkedBody(from fd: Int32, initialBuffer: Data) -> Data? {
        var buffer = initialBuffer
        var decoded = Data()
        let crlf = Data([0x0D, 0x0A])

        while true {
            var lineRange = buffer.range(of: crlf)
            while lineRange == nil {
                if serverIsStopped() { return nil }
                guard let chunk = recvChunk(from: fd) else { return nil }
                buffer.append(chunk)
                lineRange = buffer.range(of: crlf)
            }
            guard let range = lineRange else { return nil }
            let sizeLineData = buffer[..<range.lowerBound]
            buffer.removeSubrange(..<range.upperBound)

            guard let sizeLine = String(data: sizeLineData, encoding: .utf8) else {
                return nil
            }
            let hexPart = sizeLine.split(separator: ";", maxSplits: 1).first?
                .trimmingCharacters(in: .whitespaces) ?? ""
            guard let chunkSize = Int(hexPart, radix: 16), chunkSize >= 0 else {
                return nil
            }

            if chunkSize == 0 {
                // Consume optional trailer headers terminated by an empty line.
                if buffer.starts(with: crlf) {
                    return decoded
                }
                let trailerEnd = Data([0x0D, 0x0A, 0x0D, 0x0A])
                while !buffer.starts(with: crlf) && buffer.range(of: trailerEnd) == nil {
                    if serverIsStopped() { return decoded }
                    guard let chunk = recvChunk(from: fd) else { break }
                    buffer.append(chunk)
                }
                return decoded
            }

            let needed = chunkSize + 2  // payload + trailing \r\n
            while buffer.count < needed {
                if serverIsStopped() { return nil }
                guard let chunk = recvChunk(from: fd) else { return nil }
                buffer.append(chunk)
            }
            decoded.append(buffer.prefix(chunkSize))
            buffer.removeFirst(needed)
        }
    }

    private func recvChunk(from fd: Int32) -> Data? {
        var temp = [UInt8](repeating: 0, count: 4096)
        while true {
            let received = Darwin.recv(fd, &temp, temp.count, 0)
            if received > 0 {
                return Data(temp[0..<received])
            }
            if received == 0 {
                return nil
            }
            if errno == EINTR {
                continue
            }
            return nil
        }
    }

    private func sendAll(_ data: Data, to fd: Int32) -> Bool {
        data.withUnsafeBytes { rawBuffer in
            guard let baseAddress = rawBuffer.baseAddress else { return true }
            var totalSent = 0
            while totalSent < rawBuffer.count {
                let sent = Darwin.send(
                    fd,
                    baseAddress.advanced(by: totalSent),
                    rawBuffer.count - totalSent,
                    0
                )
                if sent > 0 {
                    totalSent += sent
                    continue
                }
                if sent < 0 && errno == EINTR {
                    continue
                }
                return false
            }
            return true
        }
    }

    private func serializeHTTPResponse(
        status: Int,
        headers: [String: String],
        body: Data
    ) -> Data {
        var lines = ["HTTP/1.1 \(status) \(Self.reasonPhrase(for: status))"]
        var hasContentLength = false
        var hasConnection = false

        for (key, value) in headers {
            let lower = key.lowercased()
            if lower == "content-length" { hasContentLength = true }
            if lower == "connection" { hasConnection = true }
            lines.append("\(key): \(value)")
        }
        if !hasContentLength {
            lines.append("Content-Length: \(body.count)")
        }
        if !hasConnection {
            lines.append("Connection: close")
        }

        var output = Data((lines.joined(separator: "\r\n") + "\r\n\r\n").utf8)
        output.append(body)
        return output
    }

    private static func reasonPhrase(for status: Int) -> String {
        switch status {
        case 200: return "OK"
        case 201: return "Created"
        case 202: return "Accepted"
        case 204: return "No Content"
        case 304: return "Not Modified"
        case 400: return "Bad Request"
        case 401: return "Unauthorized"
        case 403: return "Forbidden"
        case 404: return "Not Found"
        case 409: return "Conflict"
        case 422: return "Unprocessable Entity"
        case 429: return "Too Many Requests"
        case 500: return "Internal Server Error"
        case 502: return "Bad Gateway"
        case 503: return "Service Unavailable"
        case 504: return "Gateway Timeout"
        default: return "Status"
        }
    }
}

// MARK: - Thread-Safe Route Registry

private final class LoopbackRedirectRegistry: @unchecked Sendable {
    struct Route: Sendable {
        let serverID: UUID
        let port: UInt16
        let timeout: TimeInterval
    }

    static let shared = LoopbackRedirectRegistry()

    private let lock = NSLock()
    private var routes: [String: Route] = [:]

    func register(serverID: UUID, port: UInt16, timeout: TimeInterval) -> String {
        let token = UUID().uuidString
        lock.lock()
        routes[token] = Route(serverID: serverID, port: port, timeout: timeout)
        lock.unlock()
        return token
    }

    func route(for token: String) -> Route? {
        lock.lock()
        defer { lock.unlock() }
        return routes[token]
    }

    func removeRoutes(for serverID: UUID) {
        lock.lock()
        routes = routes.filter { $0.value.serverID != serverID }
        lock.unlock()
    }
}

// MARK: - Redirecting URLProtocol

/// Routes `URLSession` requests over real loopback TCP HTTP/1.1 to the bound
/// `LoopbackHTTPTestServer`, while presenting the original `request.url` and
/// `Host` header to both the server and the caller's response verifier.
private final class LoopbackRedirectingURLProtocol: URLProtocol {
    static let routeTokenHeader = "X-MacDNS-Loopback-Route-Token"
    static let baseURLHeader = "X-MacDNS-Loopback-Base-URL"

    private static let workQueue = DispatchQueue(
        label: "macdns.test.loopback-http.client",
        attributes: .concurrent
    )

    private let stateLock = NSLock()
    private var activeFD: Int32 = -1
    private var isCancelled = false

    override class func canInit(with request: URLRequest) -> Bool {
        request.value(forHTTPHeaderField: routeTokenHeader) != nil
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        let currentRequest = request
        Self.workQueue.async { [self] in
            performForwarding(for: currentRequest)
        }
    }

    override func stopLoading() {
        stateLock.lock()
        isCancelled = true
        let fd = activeFD
        stateLock.unlock()
        if fd >= 0 {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
        }
    }

    private func performForwarding(for request: URLRequest) {
        guard
            let token = request.value(forHTTPHeaderField: Self.routeTokenHeader),
            let route = LoopbackRedirectRegistry.shared.route(for: token),
            let originalURL = request.url
        else {
            deliverError(URLError(.cannotConnectToHost))
            return
        }

        let effectiveTimeout: TimeInterval
        if request.timeoutInterval > 0 {
            effectiveTimeout = min(route.timeout, request.timeoutInterval)
        } else {
            effectiveTimeout = route.timeout
        }
        let deadline = Date(timeIntervalSinceNow: max(0.01, effectiveTimeout))

        let fd = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else {
            deliverError(URLError(.cannotConnectToHost))
            return
        }

        var noSigPipe: Int32 = 1
        _ = setsockopt(
            fd,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            &noSigPipe,
            socklen_t(MemoryLayout<Int32>.size)
        )

        stateLock.lock()
        if isCancelled {
            stateLock.unlock()
            Darwin.close(fd)
            return
        }
        activeFD = fd
        stateLock.unlock()

        defer {
            stateLock.lock()
            activeFD = -1
            stateLock.unlock()
            Darwin.close(fd)
        }

        if let connectError = connectToLoopback(fd: fd, port: route.port, deadline: deadline) {
            deliverError(connectError)
            return
        }

        let body = Self.readRequestBody(from: request)
        let wireRequest = Self.serializeRequest(request, originalURL: originalURL, body: body)
        if let sendError = sendAll(wireRequest, on: fd, deadline: deadline) {
            deliverError(sendError)
            return
        }

        let method = (request.httpMethod ?? "GET").uppercased()
        switch readHTTPResponse(from: fd, requestMethod: method, deadline: deadline) {
        case .failure(let error):
            deliverError(error)
        case .success(let parsed):
            if checkCancelled() { return }
            guard
                let httpResponse = HTTPURLResponse(
                    url: originalURL,
                    statusCode: parsed.status,
                    httpVersion: "HTTP/1.1",
                    headerFields: parsed.headers
                )
            else {
                deliverError(URLError(.badServerResponse))
                return
            }
            client?.urlProtocol(
                self,
                didReceive: httpResponse,
                cacheStoragePolicy: .notAllowed
            )
            if !parsed.body.isEmpty {
                client?.urlProtocol(self, didLoad: parsed.body)
            }
            client?.urlProtocolDidFinishLoading(self)
        }
    }

    private func checkCancelled() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return isCancelled
    }

    private func deliverError(_ error: URLError) {
        if checkCancelled() { return }
        client?.urlProtocol(self, didFailWithError: error)
    }

    // MARK: - Client Socket Operations

    private func connectToLoopback(
        fd: Int32,
        port: UInt16,
        deadline: Date
    ) -> URLError? {
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        defer { _ = fcntl(fd, F_SETFL, flags) }

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_len = __uint8_t(MemoryLayout<sockaddr_in>.size)
        addr.sin_port = port.bigEndian
        _ = inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr)

        let rc = withUnsafePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if rc == 0 { return nil }
        if errno != EINPROGRESS {
            return URLError(.cannotConnectToHost)
        }

        switch waitForSocket(fd: fd, events: Int16(POLLOUT), deadline: deadline) {
        case .timedOut:
            return URLError(.timedOut)
        case .failed:
            return URLError(.cannotConnectToHost)
        case .ready:
            var soError: Int32 = 0
            var soErrorLen = socklen_t(MemoryLayout<Int32>.size)
            _ = getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &soErrorLen)
            if soError != 0 {
                return URLError(.cannotConnectToHost)
            }
            return nil
        }
    }

    private func sendAll(_ data: Data, on fd: Int32, deadline: Date) -> URLError? {
        data.withUnsafeBytes { rawBuffer in
            guard let baseAddress = rawBuffer.baseAddress else { return nil }
            var totalSent = 0
            while totalSent < rawBuffer.count {
                if checkCancelled() { return URLError(.cancelled) }
                switch waitForSocket(fd: fd, events: Int16(POLLOUT), deadline: deadline) {
                case .timedOut:
                    return URLError(.timedOut)
                case .failed:
                    return URLError(.networkConnectionLost)
                case .ready:
                    break
                }
                let sent = Darwin.send(
                    fd,
                    baseAddress.advanced(by: totalSent),
                    rawBuffer.count - totalSent,
                    0
                )
                if sent > 0 {
                    totalSent += sent
                    continue
                }
                if sent < 0 && errno == EINTR {
                    continue
                }
                return URLError(.networkConnectionLost)
            }
            return nil
        }
    }

    private enum PollStatus {
        case ready
        case timedOut
        case failed
    }

    private func waitForSocket(fd: Int32, events: Int16, deadline: Date) -> PollStatus {
        while true {
            if checkCancelled() { return .failed }
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 {
                return .timedOut
            }
            let timeoutMs = max(1, Int32(min(remaining * 1000, Double(Int32.max))))
            var pfd = pollfd(fd: fd, events: events, revents: 0)
            let rc = Darwin.poll(&pfd, 1, timeoutMs)
            if rc > 0 {
                return .ready
            }
            if rc == 0 {
                return .timedOut
            }
            if errno == EINTR {
                continue
            }
            return .failed
        }
    }

    private enum RecvResult {
        case data(Data)
        case eof
        case error(URLError)
    }

    private func recvChunk(from fd: Int32, deadline: Date) -> RecvResult {
        switch waitForSocket(fd: fd, events: Int16(POLLIN), deadline: deadline) {
        case .timedOut:
            return .error(URLError(.timedOut))
        case .failed:
            return .error(URLError(.networkConnectionLost))
        case .ready:
            break
        }
        var temp = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = Darwin.recv(fd, &temp, temp.count, 0)
            if n > 0 {
                return .data(Data(temp[0..<n]))
            }
            if n == 0 {
                return .eof
            }
            if errno == EINTR {
                continue
            }
            return .error(URLError(.networkConnectionLost))
        }
    }

    // MARK: - Request Serialization & Response Parsing

    private static func readRequestBody(from request: URLRequest) -> Data {
        if let body = request.httpBody {
            return body
        }
        guard let stream = request.httpBodyStream else {
            return Data()
        }
        stream.open()
        defer { stream.close() }
        var data = Data()
        let chunkSize = 4096
        var buffer = [UInt8](repeating: 0, count: chunkSize)
        while stream.hasBytesAvailable {
            let read = stream.read(&buffer, maxLength: chunkSize)
            guard read > 0 else { break }
            data.append(buffer, count: read)
        }
        return data
    }

    private static func serializeRequest(
        _ request: URLRequest,
        originalURL: URL,
        body: Data
    ) -> Data {
        let method = request.httpMethod ?? "GET"
        let components = URLComponents(url: originalURL, resolvingAgainstBaseURL: false)
        let rawPath = components?.percentEncodedPath ?? ""
        let path = rawPath.isEmpty ? "/" : rawPath
        let target: String
        if let query = components?.percentEncodedQuery, !query.isEmpty {
            target = "\(path)?\(query)"
        } else {
            target = path
        }

        let explicitHost = request.allHTTPHeaderFields?.first(where: {
            $0.key.caseInsensitiveCompare("Host") == .orderedSame
        })?.value

        let hostHeader: String
        if let explicitHost, !explicitHost.isEmpty {
            hostHeader = explicitHost
        } else if let host = originalURL.host {
            if let port = originalURL.port,
                !((originalURL.scheme == "https" && port == 443)
                    || (originalURL.scheme == "http" && port == 80))
            {
                hostHeader = "\(host):\(port)"
            } else {
                hostHeader = host
            }
        } else {
            hostHeader = LicenseResponseVerifier.expectedHost
        }

        var lines = [
            "\(method) \(target) HTTP/1.1",
            "Host: \(hostHeader)",
        ]

        if let allHeaders = request.allHTTPHeaderFields {
            for (key, value) in allHeaders {
                let lower = key.lowercased()
                if lower == routeTokenHeader.lowercased()
                    || lower == baseURLHeader.lowercased()
                    || lower == "host"
                    || lower == "content-length"
                    || lower == "connection"
                {
                    continue
                }
                lines.append("\(key): \(value)")
            }
        }

        if !body.isEmpty || method.uppercased() == "POST" || method.uppercased() == "PUT"
            || method.uppercased() == "PATCH"
        {
            lines.append("Content-Length: \(body.count)")
        }
        lines.append("Connection: close")

        var output = Data((lines.joined(separator: "\r\n") + "\r\n\r\n").utf8)
        output.append(body)
        return output
    }

    private struct ParsedResponse {
        let status: Int
        let headers: [String: String]
        let body: Data
    }

    private func readHTTPResponse(
        from fd: Int32,
        requestMethod: String,
        deadline: Date
    ) -> Result<ParsedResponse, URLError> {
        var buffer = Data()
        let delimiter = Data([0x0D, 0x0A, 0x0D, 0x0A])

        var headerEndRange: Range<Data.Index>?
        while headerEndRange == nil {
            switch recvChunk(from: fd, deadline: deadline) {
            case .data(let chunk):
                buffer.append(chunk)
                headerEndRange = buffer.range(of: delimiter)
            case .eof:
                return .failure(URLError(.networkConnectionLost))
            case .error(let error):
                return .failure(error)
            }
        }

        guard let endRange = headerEndRange else {
            return .failure(URLError(.badServerResponse))
        }
        let headerData = buffer[..<endRange.lowerBound]
        var remaining = Data(buffer[endRange.upperBound...])

        guard let headerString = String(data: headerData, encoding: .utf8) else {
            return .failure(URLError(.badServerResponse))
        }
        let lines = headerString.components(separatedBy: "\r\n")
        guard let statusLine = lines.first else {
            return .failure(URLError(.badServerResponse))
        }
        let statusParts = statusLine.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        guard statusParts.count >= 2, let statusCode = Int(statusParts[1]) else {
            return .failure(URLError(.badServerResponse))
        }

        var headers: [String: String] = [:]
        var lowerHeaders: [String: String] = [:]
        for line in lines.dropFirst() where !line.isEmpty {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let key = line[..<colon].trimmingCharacters(in: .whitespaces)
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            headers[key] = value
            lowerHeaders[key.lowercased()] = value
        }

        if requestMethod == "HEAD" || statusCode == 204 || statusCode == 304
            || (100...199).contains(statusCode)
        {
            return .success(ParsedResponse(status: statusCode, headers: headers, body: Data()))
        }

        if let transferEncoding = lowerHeaders["transfer-encoding"]?.lowercased(),
            transferEncoding.contains("chunked")
        {
            switch readChunkedResponseBody(from: fd, initialBuffer: remaining, deadline: deadline) {
            case .success(let body):
                return .success(ParsedResponse(status: statusCode, headers: headers, body: body))
            case .failure(let error):
                return .failure(error)
            }
        }

        if let contentLengthStr = lowerHeaders["content-length"],
            let contentLength = Int(contentLengthStr),
            contentLength >= 0
        {
            while remaining.count < contentLength {
                switch recvChunk(from: fd, deadline: deadline) {
                case .data(let chunk):
                    remaining.append(chunk)
                case .eof:
                    return .failure(URLError(.networkConnectionLost))
                case .error(let error):
                    return .failure(error)
                }
            }
            return .success(
                ParsedResponse(
                    status: statusCode,
                    headers: headers,
                    body: Data(remaining.prefix(contentLength))
                )
            )
        }

        // No Content-Length and not chunked: read until EOF.
        while true {
            switch recvChunk(from: fd, deadline: deadline) {
            case .data(let chunk):
                remaining.append(chunk)
            case .eof:
                return .success(
                    ParsedResponse(status: statusCode, headers: headers, body: remaining)
                )
            case .error(let error):
                return .failure(error)
            }
        }
    }

    private func readChunkedResponseBody(
        from fd: Int32,
        initialBuffer: Data,
        deadline: Date
    ) -> Result<Data, URLError> {
        var buffer = initialBuffer
        var decoded = Data()
        let crlf = Data([0x0D, 0x0A])

        while true {
            var lineRange = buffer.range(of: crlf)
            while lineRange == nil {
                switch recvChunk(from: fd, deadline: deadline) {
                case .data(let chunk):
                    buffer.append(chunk)
                    lineRange = buffer.range(of: crlf)
                case .eof:
                    return .failure(URLError(.networkConnectionLost))
                case .error(let error):
                    return .failure(error)
                }
            }
            guard let range = lineRange else {
                return .failure(URLError(.badServerResponse))
            }
            let sizeLineData = buffer[..<range.lowerBound]
            buffer.removeSubrange(..<range.upperBound)

            guard let sizeLine = String(data: sizeLineData, encoding: .utf8) else {
                return .failure(URLError(.badServerResponse))
            }
            let hexPart = sizeLine.split(separator: ";", maxSplits: 1).first?
                .trimmingCharacters(in: .whitespaces) ?? ""
            guard let chunkSize = Int(hexPart, radix: 16), chunkSize >= 0 else {
                return .failure(URLError(.badServerResponse))
            }
            if chunkSize == 0 {
                return .success(decoded)
            }

            let needed = chunkSize + 2
            while buffer.count < needed {
                switch recvChunk(from: fd, deadline: deadline) {
                case .data(let chunk):
                    buffer.append(chunk)
                case .eof:
                    return .failure(URLError(.networkConnectionLost))
                case .error(let error):
                    return .failure(error)
                }
            }
            decoded.append(buffer.prefix(chunkSize))
            buffer.removeFirst(needed)
        }
    }
}
