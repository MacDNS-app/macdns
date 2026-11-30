// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// Test-only FFI hooks (`dns_test_*`, compiled only into debug dylib via
/// `--features test-hooks`). Lives strictly inside `Tests/MacDNSTests/`, never
/// in `Sources/`.
enum TestResolverHooks {
    private typealias SetLocalDohUpstreamFn =
        @convention(c) (UnsafePointer<CChar>, UnsafePointer<CChar>) -> Int32
    private typealias ClearLocalDohUpstreamFn = @convention(c) () -> Int32
    private typealias SetBlocklistBaseUrlFn = @convention(c) (UnsafePointer<CChar>?) -> Int32
    private typealias SetU64HookFn = @convention(c) (UInt64) -> Int32
    private typealias SetIntHookFn = @convention(c) (Int32) -> Int32
    private typealias SnapshotCacheFn = @convention(c) () -> Int32
    private typealias StampRefreshFn = @convention(c) (UnsafePointer<CChar>, Double) -> Int32

    static func setLocalDoHUpstream(url: String, caPEM: String) -> Bool {
        guard let fn: SetLocalDohUpstreamFn = CoreDylib.shared.symbol("dns_test_set_local_doh_upstream")
        else {
            return false
        }
        return url.withCString { cURL in
            caPEM.withCString { cPEM in
                fn(cURL, cPEM) == 1
            }
        }
    }

    @discardableResult
    static func clearLocalDoHUpstream() -> Bool {
        guard let fn: ClearLocalDohUpstreamFn = CoreDylib.shared.symbol("dns_test_clear_local_doh_upstream")
        else {
            return false
        }
        return fn() == 1
    }

    @discardableResult
    static func setBlocklistBaseURL(_ url: String) -> Bool {
        guard let fn: SetBlocklistBaseUrlFn = CoreDylib.shared.symbol("dns_test_set_blocklist_base_url")
        else {
            return false
        }
        return url.withCString { fn($0) == 1 }
    }

    @discardableResult
    static func clearBlocklistBaseURL() -> Bool {
        guard let fn: SetBlocklistBaseUrlFn = CoreDylib.shared.symbol("dns_test_set_blocklist_base_url")
        else {
            return false
        }
        return fn(nil) == 1
    }

    @discardableResult
    static func setShutdownDeadlineMs(_ ms: UInt64) -> Bool {
        guard let fn: SetU64HookFn = CoreDylib.shared.symbol("dns_test_set_shutdown_deadline_ms") else {
            return false
        }
        return fn(ms) == 1
    }

    @discardableResult
    static func setHistoryFlushDelayMs(_ ms: UInt64) -> Bool {
        guard let fn: SetU64HookFn = CoreDylib.shared.symbol("dns_test_set_history_flush_delay_ms") else {
            return false
        }
        return fn(ms) == 1
    }

    /// `dns_test_hold_drain_finalizer`: while held, a stop that returned
    /// Draining stays Draining until the hold is released.
    @discardableResult
    static func holdDrainFinalizer(_ hold: Bool) -> Bool {
        guard let fn: SetIntHookFn = CoreDylib.shared.symbol("dns_test_hold_drain_finalizer") else {
            return false
        }
        return fn(hold ? 1 : 0) == 1
    }

    @discardableResult
    static func setInitRestoreDelayMs(_ ms: UInt64) -> Bool {
        guard let fn: SetU64HookFn = CoreDylib.shared.symbol("dns_test_set_init_restore_delay_ms") else {
            return false
        }
        return fn(ms) == 1
    }

    /// `dns_snapshot_cache`, the retained periodic-snapshot export. Production
    /// reaches it only through the Rust maintenance timer. Returns the written
    /// entry count, or a negative sentinel (`-1` also when the symbol is missing).
    static func snapshotCache() -> Int32 {
        guard let fn: SnapshotCacheFn = CoreDylib.shared.symbol("dns_snapshot_cache") else {
            return -1
        }
        return fn()
    }

    /// `dns_test_blocklist_stamp_refresh_for_active_session`: Rust stamps a
    /// refresh of the live session completing at `date` on the `blocklist`
    /// fragment of `stateFile`. `1` written, `0` no live session or refused,
    /// `-1` failure or a missing symbol.
    static func stampRefreshForActiveSession(stateFile: URL, at date: Date) -> Int32 {
        guard let fn: StampRefreshFn = CoreDylib.shared.symbol("dns_test_blocklist_stamp_refresh_for_active_session")
        else {
            return -1
        }
        return stateFile.path.withCString { fn($0, date.timeIntervalSinceReferenceDate) }
    }

    static func resetAll() {
        _ = clearLocalDoHUpstream()
        _ = clearBlocklistBaseURL()
        _ = setShutdownDeadlineMs(0)
        _ = setHistoryFlushDelayMs(0)
        _ = setInitRestoreDelayMs(0)
        _ = holdDrainFinalizer(false)
    }

    static func installLoopbackHooks(
        dohServer: LocalDoHTestServer,
        blocklistServer: LocalBlocklistTestServer,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        guard setLocalDoHUpstream(url: dohServer.url, caPEM: dohServer.caPEM) else {
            let message =
                "dns_test_set_local_doh_upstream failed; refusing to start resolver without loopback DoH hook"
            XCTFail(message, file: file, line: line)
            throw NSError(
                domain: "TestResolverHooks",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: message]
            )
        }
        guard setBlocklistBaseURL(blocklistServer.baseURL) else {
            _ = clearLocalDoHUpstream()
            let message =
                "dns_test_set_blocklist_base_url failed; refusing to start resolver without loopback blocklist hook"
            XCTFail(message, file: file, line: line)
            throw NSError(
                domain: "TestResolverHooks",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: message]
            )
        }
    }
}

/// Minimal loopback TLS+HTTP/2 DoH server backed by `bun` (or `node`) +
/// self-signed certificate generated via `openssl` in `tempDir`. Answers any
/// DNS A query with `93.184.216.34` and logs every queried QNAME to `queryLog`.
final class LocalDoHTestServer {
    let url: String
    let caPEM: String
    let queryLogFile: URL
    private let process: Process

    init(tempDir: URL) throws {
        let certFile = tempDir.appendingPathComponent("doh-cert.pem")
        let keyFile = tempDir.appendingPathComponent("doh-key.pem")
        let cnfFile = tempDir.appendingPathComponent("openssl.cnf")
        let scriptFile = tempDir.appendingPathComponent("doh-server.mjs")
        let readyFile = tempDir.appendingPathComponent("doh-ready.txt")
        self.queryLogFile = tempDir.appendingPathComponent("doh-queries.log")

        let opensslCnf = """
            [req]
            distinguished_name = dn
            x509_extensions = v3_ext
            prompt = no

            [dn]
            CN = localhost

            [v3_ext]
            basicConstraints = critical,CA:FALSE
            keyUsage = digitalSignature,keyEncipherment
            extendedKeyUsage = serverAuth
            subjectAltName = DNS:localhost,IP:127.0.0.1
            """
        try Data(opensslCnf.utf8).write(to: cnfFile)

        let gen = Process()
        gen.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        gen.arguments = [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", keyFile.path,
            "-out", certFile.path,
            "-days", "1",
            "-config", cnfFile.path,
        ]
        gen.standardOutput = FileHandle.nullDevice
        gen.standardError = FileHandle.nullDevice
        try gen.run()
        gen.waitUntilExit()
        guard gen.terminationStatus == 0 else {
            throw NSError(
                domain: "LocalDoHTestServer",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "openssl certificate generation failed"]
            )
        }

        self.caPEM = try String(contentsOf: certFile, encoding: .utf8)

        let script = #"""
            import fs from "node:fs";
            import http2 from "node:http2";

            const [certPath, keyPath, readyPath, logPath] = process.argv.slice(2);

            function parseQname(buf) {
              let idx = 12;
              const labels = [];
              while (idx < buf.length) {
                const len = buf[idx++];
                if (len === 0) break;
                if ((len & 0xc0) !== 0 || idx + len > buf.length) break;
                labels.push(buf.subarray(idx, idx + len).toString("utf8"));
                idx += len;
              }
              const qtype = idx + 2 <= buf.length ? buf.readUInt16BE(idx) : 1;
              const qclass = idx + 4 <= buf.length ? buf.readUInt16BE(idx + 2) : 1;
              const questionEnd = Math.min(idx + 4, buf.length);
              return { qname: labels.join(".").toLowerCase(), qtype, qclass, questionEnd };
            }

            function buildReply(query) {
              const { qname, qtype, questionEnd } = parseQname(query);
              fs.appendFileSync(logPath, qname + "\n");
              const txid = query.subarray(0, 2);
              const rd = query[2] & 0x01;
              const question = query.subarray(12, questionEnd);
              const header = Buffer.alloc(12);
              txid.copy(header, 0);
              header[2] = 0x81 | rd;
              header[3] = 0x80;
              header.writeUInt16BE(1, 4);
              if (qtype === 1) {
                header.writeUInt16BE(1, 6);
                const answer = Buffer.from([
                  0xc0, 0x0c,
                  0x00, 0x01,
                  0x00, 0x01,
                  0x00, 0x00, 0x00, 0x3c,
                  0x00, 0x04,
                  93, 184, 216, 34,
                ]);
                return Buffer.concat([header, question, answer]);
              }
              header.writeUInt16BE(0, 6);
              return Buffer.concat([header, question]);
            }

            const server = http2.createSecureServer({
              cert: fs.readFileSync(certPath),
              key: fs.readFileSync(keyPath),
              allowHTTP1: false,
            });

            server.on("stream", (stream, headers) => {
              const method = headers[":method"] || "POST";
              if (method === "GET") {
                const path = headers[":path"] || "";
                const m = /[?&]dns=([^&]+)/.exec(path);
                const query = m ? Buffer.from(m[1], "base64url") : Buffer.alloc(0);
                const reply = query.length >= 12 ? buildReply(query) : Buffer.alloc(0);
                stream.respond({
                  ":status": 200,
                  "content-type": "application/dns-message",
                  "content-length": String(reply.length),
                });
                stream.end(reply);
                return;
              }
              const chunks = [];
              stream.on("data", (chunk) => chunks.push(chunk));
              stream.on("end", () => {
                const query = Buffer.concat(chunks);
                const reply = query.length >= 12 ? buildReply(query) : Buffer.alloc(0);
                stream.respond({
                  ":status": 200,
                  "content-type": "application/dns-message",
                  "content-length": String(reply.length),
                });
                stream.end(reply);
              });
            });

            server.listen(0, "127.0.0.1", () => {
              const addr = server.address();
              fs.writeFileSync(readyPath, String(addr.port));
            });
            """#
        try Data(script.utf8).write(to: scriptFile)

        let (runtime, prefixArgs) = Self.findJSRuntime()
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: runtime)
        proc.arguments =
            prefixArgs + [
                scriptFile.path, certFile.path, keyFile.path, readyFile.path, queryLogFile.path,
            ]
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        try proc.run()
        self.process = proc

        let deadline = Date().addingTimeInterval(5.0)
        var boundPort: UInt16?
        while Date() < deadline {
            if let text = try? String(contentsOf: readyFile, encoding: .utf8)
                .trimmingCharacters(in: .whitespacesAndNewlines),
                let p = UInt16(text), p > 0
            {
                boundPort = p
                break
            }
            Thread.sleep(forTimeInterval: 0.02)
        }
        guard let port = boundPort else {
            proc.terminate()
            throw NSError(
                domain: "LocalDoHTestServer",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: "Local DoH server did not bind within 5s"]
            )
        }
        self.url = "https://127.0.0.1:\(port)/dns-query"
    }

    func queriedNames() -> [String] {
        guard let text = try? String(contentsOf: queryLogFile, encoding: .utf8) else { return [] }
        return text.split(separator: "\n").map(String.init)
    }

    func stop() {
        if process.isRunning {
            process.terminate()
            process.waitUntilExit()
        }
    }

    deinit {
        stop()
    }

    static func findJSRuntime() -> (executable: String, prefixArguments: [String]) {
        for candidate in [
            "/opt/homebrew/bin/bun", "/usr/local/bin/bun", "/opt/homebrew/bin/node", "/usr/local/bin/node",
        ] where FileManager.default.isExecutableFile(atPath: candidate) {
            return (candidate, [])
        }
        return ("/usr/bin/env", ["node"])
    }
}

/// Minimal loopback HTTP server backed by `bun`/`node` `node:http` serving valid
/// RPZ blocklist entries (`blocked-test.example CNAME .`) for every path with
/// `200 OK` and logging every requested path.
final class LocalBlocklistTestServer {
    let baseURL: String
    let requestLogFile: URL
    private let process: Process

    init(tempDir: URL) throws {
        let scriptFile = tempDir.appendingPathComponent("blocklist-server.mjs")
        let readyFile = tempDir.appendingPathComponent("blocklist-ready.txt")
        self.requestLogFile = tempDir.appendingPathComponent("blocklist-requests.log")

        let script = #"""
            import fs from "node:fs";
            import http from "node:http";

            const [readyPath, logPath] = process.argv.slice(2);
            const body = [
              "$TTL 300",
              "@ SOA localhost. root.localhost. 1 43200 3600 86400 300",
              "  NS  localhost.",
              "blocked-test.example CNAME .",
              "*.blocked-test.example CNAME .",
              "",
            ].join("\n");
            const bodyBuf = Buffer.from(body, "utf8");

            const server = http.createServer((req, res) => {
              fs.appendFileSync(logPath, (req.url || "/") + "\n");
              res.writeHead(200, {
                "content-type": "text/plain; charset=utf-8",
                "content-length": String(bodyBuf.length),
                etag: '"test-blocklist-v1"',
              });
              res.end(bodyBuf);
            });

            server.listen(0, "127.0.0.1", () => {
              const addr = server.address();
              fs.writeFileSync(readyPath, String(addr.port));
            });
            """#
        try Data(script.utf8).write(to: scriptFile)

        let (runtime, prefixArgs) = LocalDoHTestServer.findJSRuntime()
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: runtime)
        proc.arguments = prefixArgs + [scriptFile.path, readyFile.path, requestLogFile.path]
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        try proc.run()
        self.process = proc

        let deadline = Date().addingTimeInterval(5.0)
        var boundPort: UInt16?
        while Date() < deadline {
            if let text = try? String(contentsOf: readyFile, encoding: .utf8)
                .trimmingCharacters(in: .whitespacesAndNewlines),
                let p = UInt16(text), p > 0
            {
                boundPort = p
                break
            }
            Thread.sleep(forTimeInterval: 0.02)
        }
        guard let port = boundPort else {
            proc.terminate()
            throw NSError(
                domain: "LocalBlocklistTestServer",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Local blocklist server did not bind within 5s"]
            )
        }
        self.baseURL = "http://127.0.0.1:\(port)"
    }

    func requestedPaths() -> [String] {
        guard let text = try? String(contentsOf: requestLogFile, encoding: .utf8) else { return [] }
        return text.split(separator: "\n").map(String.init)
    }

    func stop() {
        if process.isRunning {
            process.terminate()
            process.waitUntilExit()
        }
    }

    deinit {
        stop()
    }
}

/// Minimal loopback UDP and TCP DNS query client shared by contract and
/// lifecycle acceptance tests.
enum LoopbackDNSQueryClient {
    private static func buildAQueryPacket(domain: String) -> [UInt8] {
        var packet: [UInt8] = [
            0x12, 0x34,  // ID
            0x01, 0x00,  // RD=1
            0x00, 0x01,  // QDCOUNT=1
            0x00, 0x00,  // ANCOUNT=0
            0x00, 0x00,  // NSCOUNT=0
            0x00, 0x00,  // ARCOUNT=0
        ]
        for label in domain.split(separator: ".") {
            let bytes = Array(label.utf8)
            packet.append(UInt8(bytes.count))
            packet.append(contentsOf: bytes)
        }
        packet.append(0x00)
        packet.append(contentsOf: [0x00, 0x01, 0x00, 0x01])  // QTYPE=A, QCLASS=IN
        return packet
    }

    /// Sends a minimal DNS A query over UDP to `127.0.0.1:port` and waits for a reply.
    static func sendUDPAQuery(domain: String, port: UInt16) -> [UInt8]? {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        var timeout = timeval(tv_sec: 4, tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        var server = sockaddr_in()
        server.sin_family = sa_family_t(AF_INET)
        server.sin_len = __uint8_t(MemoryLayout<sockaddr_in>.size)
        server.sin_port = port.bigEndian
        _ = inet_pton(AF_INET, "127.0.0.1", &server.sin_addr)

        let packet = buildAQueryPacket(domain: domain)
        let sent = withUnsafePointer(to: &server) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                sendto(fd, packet, packet.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard sent == packet.count else { return nil }

        var buffer = [UInt8](repeating: 0, count: 1024)
        let received = recv(fd, &buffer, buffer.count, 0)
        guard received >= 12 else { return nil }
        return Array(buffer.prefix(received))
    }

    /// Sends a minimal DNS A query over TCP (2-byte big-endian length prefix)
    /// to `127.0.0.1:port` and reads the length-prefixed reply.
    static func sendTCPAQuery(domain: String, port: UInt16) -> [UInt8]? {
        let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        var timeout = timeval(tv_sec: 4, tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        var server = sockaddr_in()
        server.sin_family = sa_family_t(AF_INET)
        server.sin_len = __uint8_t(MemoryLayout<sockaddr_in>.size)
        server.sin_port = port.bigEndian
        _ = inet_pton(AF_INET, "127.0.0.1", &server.sin_addr)

        let connected = withUnsafePointer(to: &server) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connected == 0 else { return nil }

        let packet = buildAQueryPacket(domain: domain)
        var framed = [UInt8((packet.count >> 8) & 0xFF), UInt8(packet.count & 0xFF)]
        framed.append(contentsOf: packet)

        var totalSent = 0
        while totalSent < framed.count {
            let n = framed.withUnsafeBytes { raw in
                Darwin.send(fd, raw.baseAddress!.advanced(by: totalSent), framed.count - totalSent, 0)
            }
            if n < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if n == 0 { return nil }
            totalSent += n
        }

        func readExact(_ count: Int) -> [UInt8]? {
            var buf = [UInt8](repeating: 0, count: count)
            var totalRead = 0
            while totalRead < count {
                let n = buf.withUnsafeMutableBytes { raw in
                    Darwin.recv(fd, raw.baseAddress!.advanced(by: totalRead), count - totalRead, 0)
                }
                if n < 0 {
                    if errno == EINTR { continue }
                    return nil
                }
                if n == 0 { return nil }
                totalRead += n
            }
            return buf
        }

        guard let lengthBytes = readExact(2) else { return nil }
        let replyLength = (Int(lengthBytes[0]) << 8) | Int(lengthBytes[1])
        guard replyLength >= 12 else { return nil }
        return readExact(replyLength)
    }

    static func parseARecords(from packet: [UInt8]) -> [[UInt8]] {
        guard packet.count >= 12 else { return [] }
        let qdCount = Int(packet[4]) << 8 | Int(packet[5])
        let anCount = Int(packet[6]) << 8 | Int(packet[7])
        var offset = 12

        func skipName(_ idx: inout Int) -> Bool {
            while idx < packet.count {
                let len = Int(packet[idx])
                if len == 0 {
                    idx += 1
                    return true
                }
                if (len & 0xC0) == 0xC0 {
                    guard idx + 1 < packet.count else { return false }
                    idx += 2
                    return true
                }
                idx += 1 + len
            }
            return false
        }

        for _ in 0..<qdCount {
            guard skipName(&offset), offset + 4 <= packet.count else { return [] }
            offset += 4
        }

        var addresses: [[UInt8]] = []
        for _ in 0..<anCount {
            guard skipName(&offset), offset + 10 <= packet.count else { break }
            let rrType = Int(packet[offset]) << 8 | Int(packet[offset + 1])
            let rdLen = Int(packet[offset + 8]) << 8 | Int(packet[offset + 9])
            offset += 10
            guard offset + rdLen <= packet.count else { break }
            if rrType == 1, rdLen == 4 {
                addresses.append(Array(packet[offset..<(offset + 4)]))
            }
            offset += rdLen
        }
        return addresses
    }
}

/// Fatia 0 end-to-end Swift acceptance tests covering hermetic
/// `AgentTestEnvironment`, `Draining` vs `Stopped` lifecycle, session-bound
/// blocklist mutations, and clean-subprocess `SIGTERM` drain vs absolute
/// termination budget enforcement.
final class Fatia0LifecycleAcceptanceTests: XCTestCase {
    private static let sigtermModeEnvKey = "MACDNS_FATIA0_SIGTERM_MODE"
    private static let sigtermStateRootEnvKey = "MACDNS_FATIA0_SIGTERM_STATE_ROOT"
    private static let sigtermReadyFileEnvKey = "MACDNS_FATIA0_SIGTERM_READY_FILE"
    private static let sigtermDohURLEnvKey = "MACDNS_FATIA0_SIGTERM_DOH_URL"
    private static let sigtermDohCAFileEnvKey = "MACDNS_FATIA0_SIGTERM_DOH_CA_FILE"
    private static let sigtermBlocklistURLEnvKey = "MACDNS_FATIA0_SIGTERM_BLOCKLIST_URL"
    private static let sigtermBudgetEnvKey = "MACDNS_FATIA0_SIGTERM_BUDGET_SEC"

    // Retains production signal sources installed in the subprocess SIGTERM driver.
    private static var retainedTerminationSources: (sigTerm: DispatchSourceSignal, sigInt: DispatchSourceSignal)?

    // MARK: - Subprocess SIGTERM driver (no-op unless invoked by parent test)

    func testSubprocessSigtermDriver() throws {
        guard let mode = ProcessInfo.processInfo.environment[Self.sigtermModeEnvKey],
            !mode.isEmpty,
            let rootPath = ProcessInfo.processInfo.environment[Self.sigtermStateRootEnvKey],
            let readyPath = ProcessInfo.processInfo.environment[Self.sigtermReadyFileEnvKey]
        else {
            return
        }

        let stateRoot = URL(fileURLWithPath: rootPath, isDirectory: true)
        let budget = Double(ProcessInfo.processInfo.environment[Self.sigtermBudgetEnvKey] ?? "") ?? 5.0

        if mode == "construction-blocked" {
            runConstructionBlockedSigtermDriver(stateRoot: stateRoot, readyPath: readyPath, budget: budget)
            return
        }

        guard let dohURL = ProcessInfo.processInfo.environment[Self.sigtermDohURLEnvKey],
            let caFile = ProcessInfo.processInfo.environment[Self.sigtermDohCAFileEnvKey],
            let caPEM = try? String(contentsOfFile: caFile, encoding: .utf8),
            let blocklistURL = ProcessInfo.processInfo.environment[Self.sigtermBlocklistURLEnvKey],
            !blocklistURL.isEmpty
        else {
            exit(90)
        }

        guard TestResolverHooks.setLocalDoHUpstream(url: dohURL, caPEM: caPEM),
            TestResolverHooks.setBlocklistBaseURL(blocklistURL)
        else {
            exit(90)
        }

        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let timeline = mode == "timeout" ? SigtermTimeline() : nil
        let env: AgentTestEnvironment
        if let timeline {
            env = AgentTestEnvironment.isolated(
                stateRoot: stateRoot,
                resolverPort: port,
                licenseAdmission: timeline.licenseAdmission,
                networkAndWakeMonitor: timeline.monitor
            )
        } else {
            env = AgentTestEnvironment.isolated(stateRoot: stateRoot, resolverPort: port)
        }
        let agent = MacDNSAgent(environment: env)

        // Enable lookup history in state.json so the query is persisted.
        var initialConfig = FullConfigNormalizationPolicy.defaults()
        initialConfig[QueryHistorySettings.enabledKey] = true
        let initialData = try JSONSerialization.data(withJSONObject: initialConfig)
        try initialData.write(to: env.stateFile, options: .atomic)
        XCTAssertTrue(
            ResolverModule.shared.configureHistory(
                QueryHistorySettings(enabled: true, retentionDays: 7, popularCount: 0, popularDays: 7)
            ))

        let started = DispatchSemaphore(value: 0)
        var didStart = false
        agent.startResolver { ok in
            didStart = ok
            started.signal()
        }
        _ = started.wait(timeout: .now() + 10)
        guard didStart else { exit(91) }

        let boundPort = ResolverModule.shared.boundPort()
        guard boundPort == port else { exit(92) }

        // Execute a real UDP lookup through the local DoH upstream.
        let reply = LoopbackDNSQueryClient.sendUDPAQuery(
            domain: "sigterm-probe.private.macdns-test.com",
            port: port
        )
        guard let reply, (reply[3] & 0x0F) == 0 else { exit(93) }

        if mode == "clean" {
            // Brief flush delay so overlapping stop stays in Draining when SIGTERM arrives.
            guard TestResolverHooks.setHistoryFlushDelayMs(350) else { exit(96) }
        } else if mode == "timeout" {
            // The 4 s flush outlasts both the first stop's deadline and the
            // SIGTERM budget, so the resolver stays Draining throughout.
            guard TestResolverHooks.setHistoryFlushDelayMs(4_000) else { exit(96) }
        } else if mode == "main-blocked" {
            // Block DispatchQueue.main for 3.0s right before SIGTERM arrives to
            // prove termination runs on its dedicated queue rather than .main.
        } else {
            exit(95)
        }

        // Install the real production SIGTERM/SIGINT handler from EntryPoint.swift.
        let reportURL = stateRoot.appendingPathComponent(SigtermTimeline.reportFileName)
        let signalSources = AgentMain.installTerminationSignalSources(
            for: Self.resolveSigtermAgent(agent, recordingIn: timeline),
            terminationBudget: budget,
            onExit: { code in
                timeline?.finish(exitCode: code, writingTo: reportURL)
                exit(code)
            }
        )
        Self.retainedTerminationSources = signalSources

        if mode == "main-blocked" {
            DispatchQueue.main.async {
                try? Data("ready:\(port)".utf8).write(
                    to: URL(fileURLWithPath: readyPath),
                    options: .atomic
                )
                Thread.sleep(forTimeInterval: 3.0)
            }
            withExtendedLifetime(signalSources) {
                RunLoop.main.run()
            }
            return
        }

        // Start overlapping stop FIRST and wait until Draining is observed before
        // signaling ready, guaranteeing SIGTERM lands during Draining. In
        // timeout mode the first stop carries its own short deadline, the only
        // internal caller of `stopAllServices(deadline:)`, so it hands back
        // Draining while SIGTERM waits and SIGTERM has to retry into Rust.
        if let timeline {
            timeline.record("first-stop-start")
            DispatchQueue.global(qos: .userInitiated).async {
                _ = MacDNSAgent.shutdownServices(of: { agent }, terminationBudget: SigtermTimeline.firstStopBudget)
            }
        } else {
            DispatchQueue.global(qos: .userInitiated).async {
                agent.stopResolverForce(force: false) { _ in }
            }
        }

        let drainingDeadline = Date().addingTimeInterval(5.0)
        var observedDraining = false
        while Date() < drainingDeadline {
            if ResolverModule.shared.lifecycleState() == .draining {
                observedDraining = true
                break
            }
            Thread.sleep(forTimeInterval: 0.005)
        }
        guard observedDraining else { exit(94) }

        try Data("ready:\(port)".utf8).write(to: URL(fileURLWithPath: readyPath), options: .atomic)
        withExtendedLifetime(signalSources) {
            RunLoop.main.run()
        }
    }

    /// The parent holds `state.json.lock`, so constructing the agent blocks in
    /// `bootstrapRequiredFiles()` the way a launching agent blocks behind the
    /// App's fallback writer. Installing the signal sources must not construct
    /// the agent, and SIGTERM must still exit within the budget.
    private func runConstructionBlockedSigtermDriver(stateRoot: URL, readyPath: String, budget: Double) {
        let env = AgentTestEnvironment.isolated(stateRoot: stateRoot, resolverPort: 0)
        let constructionAttempted = LockedFlag()
        let signalSources = AgentMain.installTerminationSignalSources(
            for: Self.makeAgent(env, recordingAttemptIn: constructionAttempted),
            terminationBudget: budget
        )
        Self.retainedTerminationSources = signalSources
        guard !constructionAttempted.value else { exit(97) }

        try? Data("ready:0".utf8).write(to: URL(fileURLWithPath: readyPath), options: .atomic)
        withExtendedLifetime(signalSources) {
            RunLoop.main.run()
        }
    }

    private static func makeAgent(
        _ env: AgentTestEnvironment,
        recordingAttemptIn flag: LockedFlag
    ) -> MacDNSAgent {
        flag.set()
        return MacDNSAgent(environment: env)
    }

    /// `shutdownServices(of:)` resolves the agent right after it fixes its
    /// deadline, so this marks the start of the SIGTERM budget.
    private static func resolveSigtermAgent(
        _ agent: MacDNSAgent,
        recordingIn timeline: SigtermTimeline?
    ) -> MacDNSAgent {
        timeline?.record("sigterm")
        return agent
    }

    // MARK: - Acceptance tests

    func testHermeticEnableStopZeroHostLeakAndPrivateSuffixReachesControlledDoH() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        defer {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }

        let hostAppSupport = PathResolver.applicationSupportDir
        let hostStateMtimeBefore = fileModificationDate(PathResolver.stateFile)
        let hostBlocklistMtimeBefore = fileModificationDate(PathResolver.blocklistSettings)
        let hostBlocklistsDirMtimeBefore = fileModificationDate(PathResolver.blocklistsDir)

        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        XCTAssertNotEqual(port, 5335)

        let notifier = RecordingAgentReadinessNotifier()
        let proxyStub = StubAgentProxyControlClient()
        let licenseStub = StubAgentLicenseController(allowed: true)
        let networkReadyGate = IsolatedNetworkReadyGate(initiallyOpen: false)
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            licenseAdmission: licenseStub,
            proxyControlClient: proxyStub,
            networkReadyGate: networkReadyGate.workGate,
            readinessNotifier: notifier
        )
        let agent = MacDNSAgent(environment: env)

        // Configure an enabled blocklist category (adsTracking: .normal) in tempDir.
        var blocklistSettings = BlocklistSettings(
            enabled: true,
            categories: [],
            dbBasePath: env.blocklistsDir.path
        )
        blocklistSettings.setLevel(.normal, for: .adsTracking)
        XCTAssertNotNil(env.blocklistStore.mutate { _ in blocklistSettings })

        // Start via the real Enable path.
        let started = expectation(description: "agent started")
        agent.startResolver { ok in
            XCTAssertTrue(ok, "hermetic Enable must succeed")
            started.fulfill()
        }
        wait(for: [started], timeout: 10)

        XCTAssertEqual(ResolverModule.shared.boundPort(), port)
        XCTAssertEqual(ResolverModule.shared.lifecycleState(), .serving)
        XCTAssertEqual(proxyStub.ensureSessionInstalledCount, 1)
        XCTAssertTrue(licenseStub.servicesRunning)
        XCTAssertFalse(notifier.postedNames.isEmpty, "readiness hints must be recorded in memory")

        // Query an unrouted non-built-in name: with zero host ephemeral routes,
        // it must reach our controlled local DoH upstream and return 93.184.216.34.
        let reply = try XCTUnwrap(
            LoopbackDNSQueryClient.sendUDPAQuery(
                domain: "hermetic-check.private.macdns-test.com",
                port: port
            ),
            "UDP lookup must succeed against controlled local DoH upstream"
        )
        XCTAssertEqual(reply[3] & 0x0F, 0, "controlled local DoH lookup must return NOERROR (RCODE 0)")
        XCTAssertEqual(
            LoopbackDNSQueryClient.parseARecords(from: reply),
            [[93, 184, 216, 34]],
            "answer must come from controlled local DoH server"
        )
        XCTAssertTrue(
            dohServer.queriedNames().contains("hermetic-check.private.macdns-test.com"),
            "query must reach controlled local DoH upstream, got: \(dohServer.queriedNames())"
        )

        // Built-in private suffix (.internal) must stay local (NXDOMAIN) with zero
        // host DHCP ephemeral routes injected.
        let internalReply = try XCTUnwrap(
            LoopbackDNSQueryClient.sendUDPAQuery(domain: "hermetic-check.corp.internal", port: port),
            "built-in .internal query must answer locally"
        )
        XCTAssertEqual(internalReply[3] & 0x0F, 3, "built-in .internal must return NXDOMAIN without host DHCP routes")

        // Explicitly release the closed networkReadyGate only after local hooks are active,
        // then run a real blocklist refresh against the loopback blocklist server.
        let sessionGen = ResolverModule.shared.currentSessionGeneration()
        XCTAssertGreaterThan(sessionGen, 0)
        XCTAssertEqual(
            ResolverModule.shared.configureBlocklist(
                stateFile: env.stateFile.path,
                blocklistsDir: env.blocklistsDir.path,
                expectedSession: sessionGen
            ),
            .applied
        )

        let gateOpened = DispatchSemaphore(value: 0)
        Task {
            await networkReadyGate.open()
            gateOpened.signal()
        }
        XCTAssertEqual(
            gateOpened.wait(timeout: .now() + 5),
            .success,
            "isolated network-ready gate must open cleanly"
        )

        let refreshResult = ResolverModule.shared.forceBlocklistUpdateResult(expectedSession: sessionGen)
        XCTAssertTrue(
            refreshResult == .changed || refreshResult == .unchanged,
            "forced blocklist refresh against loopback server must succeed, got \(refreshResult)"
        )

        // 1. Requests must hit the loopback blocklist server (never GitHub/jsDelivr).
        let requestedPaths = blocklistServer.requestedPaths()
        XCTAssertFalse(
            requestedPaths.isEmpty,
            "blocklist refresh must send requests to the loopback blocklist server"
        )
        XCTAssertTrue(
            requestedPaths.contains("/multi.txt"),
            "adsTracking .normal refresh must request /multi.txt from loopback server, got: \(requestedPaths)"
        )

        // 2. Built LMDB database directory + data.mdb + .current must be published under tempDir/blocklists/.
        let stableDbDir = env.blocklistsDir.appendingPathComponent("ads_tracking_multi.db", isDirectory: true)
        let currentPointerFile = stableDbDir.appendingPathComponent(".current")
        XCTAssertTrue(
            FileManager.default.fileExists(atPath: currentPointerFile.path),
            "expected .current pointer at \(currentPointerFile.path)"
        )
        let versionedDirName = try String(contentsOf: currentPointerFile, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        XCTAssertFalse(versionedDirName.isEmpty, ".current must point to a versioned LMDB directory")
        let versionedDbDir = env.blocklistsDir.appendingPathComponent(versionedDirName, isDirectory: true)
        let dataMdbFile = versionedDbDir.appendingPathComponent("data.mdb")
        XCTAssertTrue(
            FileManager.default.fileExists(atPath: dataMdbFile.path),
            "expected built LMDB data.mdb at \(dataMdbFile.path)"
        )

        // Stop cleanly.
        let stopped = expectation(description: "agent stopped")
        agent.stopResolverForce(force: false) { ok in
            XCTAssertTrue(ok, "hermetic Stop must confirm Stopped")
            stopped.fulfill()
        }
        wait(for: [stopped], timeout: 10)

        XCTAssertTrue(ResolverModule.shared.isStopped())
        XCTAssertEqual(ResolverModule.shared.boundPort(), 0)
        XCTAssertFalse(licenseStub.servicesRunning)
        XCTAssertEqual(proxyStub.disconnectCount, 1)

        // 3. Verify host HOME files remain completely untouched and tempDir contains all artifacts.
        XCTAssertTrue(FileManager.default.fileExists(atPath: env.stateFile.path))
        XCTAssertFalse(
            FileManager.default.fileExists(atPath: env.blocklistSettings.path),
            "blocklist settings live only in state.json"
        )
        XCTAssertEqual(
            fileModificationDate(PathResolver.stateFile),
            hostStateMtimeBefore,
            "host \(hostAppSupport.path)/state.json must never be touched"
        )
        XCTAssertEqual(
            fileModificationDate(PathResolver.blocklistSettings),
            hostBlocklistMtimeBefore,
            "host \(hostAppSupport.path)/blocklist_settings.json must never be touched"
        )
        XCTAssertEqual(
            fileModificationDate(PathResolver.blocklistsDir),
            hostBlocklistsDirMtimeBefore,
            "host \(hostAppSupport.path)/blocklists must never be touched"
        )
    }

    func testStopReturnsFalseWhileDrainingThenTransitionsToStoppedAndAllowsReEnable() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        let agent = MacDNSAgent(environment: env)
        defer {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }

        let started = expectation(description: "started")
        agent.startResolver { ok in
            XCTAssertTrue(ok)
            started.fulfill()
        }
        wait(for: [started], timeout: 10)

        let sessionGen = ResolverModule.shared.currentSessionGeneration()
        XCTAssertGreaterThan(sessionGen, 0)

        // A delayed history flush keeps teardown in Draining past a tight deadline.
        XCTAssertTrue(TestResolverHooks.setHistoryFlushDelayMs(1_000))
        let tightDeadline = DispatchTime.now() + .milliseconds(150)
        let firstStop = ResolverModule.shared.stop(force: true, deadline: tightDeadline)
        XCTAssertTrue(TestResolverHooks.setHistoryFlushDelayMs(0))
        XCTAssertFalse(firstStop, "ResolverModule.stop() must return false while Draining")
        XCTAssertEqual(ResolverModule.shared.lifecycleState(), .draining)
        XCTAssertFalse(ResolverModule.shared.isStopped())

        // Once the delayed flush ends, the single finalizer finishes and publishes Stopped.
        XCTAssertTrue(
            ResolverModule.shared.waitUntilStopped(timeoutMs: 5_000),
            "resolver must transition from Draining to Stopped once the drain ends"
        )
        XCTAssertTrue(ResolverModule.shared.isStopped())

        // Re-Enable on the same port succeeds after Stopped is confirmed.
        let restarted = expectation(description: "restarted")
        agent.startResolver { ok in
            XCTAssertTrue(ok, "Enable must succeed after Draining completes to Stopped")
            restarted.fulfill()
        }
        wait(for: [restarted], timeout: 10)
        XCTAssertEqual(ResolverModule.shared.boundPort(), port)
        XCTAssertGreaterThan(ResolverModule.shared.currentSessionGeneration(), sessionGen)

        let finalStop = expectation(description: "final stop")
        agent.stopResolverForce(force: false) { ok in
            XCTAssertTrue(ok)
            finalStop.fulfill()
        }
        wait(for: [finalStop], timeout: 10)
    }

    func testOverlappingStopJoinedOnGenerationDoesNotTearDownRestartedGeneration() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        let agent = MacDNSAgent(environment: env)
        defer {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }

        let startG = expectation(description: "start generation G")
        agent.startResolver { ok in
            XCTAssertTrue(ok)
            startG.fulfill()
        }
        wait(for: [startG], timeout: 10)

        let generationG = ResolverModule.shared.currentSessionGeneration()
        XCTAssertGreaterThan(generationG, 0)

        // A delayed history flush holds teardown of G in Draining.
        XCTAssertTrue(TestResolverHooks.setHistoryFlushDelayMs(1_000))

        // Dispatch stop 1 and wait until Rust is held in Draining(G).
        let stop1Done = DispatchSemaphore(value: 0)
        var stop1Succeeded = false
        DispatchQueue.global(qos: .userInitiated).async {
            agent.stopResolverForce(force: false) { ok in
                stop1Succeeded = ok
                stop1Done.signal()
            }
        }

        XCTAssertTrue(
            waitForLifecycleState(.draining, timeout: 5.0),
            "stop 1 must enter Draining(G) while the history flush is delayed"
        )

        // Dispatch stop 2 concurrently so it joins stop 1 on generation G.
        let stop2Done = DispatchSemaphore(value: 0)
        var stop2Result: Bool?
        DispatchQueue.global(qos: .userInitiated).async {
            agent.stopResolverForce(force: false) { ok in
                stop2Result = ok
                stop2Done.signal()
            }
        }
        Thread.sleep(forTimeInterval: 0.1)
        // The delayed flush of G is under way by now.
        XCTAssertTrue(TestResolverHooks.setHistoryFlushDelayMs(0))

        // Start G+1 as soon as the drain of G ends.
        XCTAssertTrue(ResolverModule.shared.waitUntilStopped(timeoutMs: 5_000))

        let restartDone = DispatchSemaphore(value: 0)
        var restartSucceeded = false
        agent.startResolver { ok in
            restartSucceeded = ok
            restartDone.signal()
        }

        XCTAssertEqual(stop1Done.wait(timeout: .now() + 10), .success, "stop 1 must complete")
        XCTAssertEqual(stop2Done.wait(timeout: .now() + 10), .success, "overlapping stop 2 must complete")
        XCTAssertEqual(restartDone.wait(timeout: .now() + 10), .success, "restart G+1 must complete")

        XCTAssertTrue(stop1Succeeded, "stop 1 must confirm generation G stopped")
        XCTAssertNotNil(stop2Result)
        XCTAssertTrue(restartSucceeded, "restarting generation G+1 must succeed")
        XCTAssertEqual(
            ResolverModule.shared.lifecycleState(),
            .serving,
            "overlapping stop 2 joined on generation G must not tear down restarted generation G+1"
        )
        XCTAssertGreaterThan(
            ResolverModule.shared.currentSessionGeneration(),
            generationG,
            "restarted session generation must be strictly greater than G"
        )
        XCTAssertEqual(ResolverModule.shared.boundPort(), port)

        let finalStop = expectation(description: "final stop G+1")
        agent.stopResolverForce(force: false) { ok in
            XCTAssertTrue(ok)
            finalStop.fulfill()
        }
        wait(for: [finalStop], timeout: 10)
    }

    func testShutdownServicesRespectsBudgetWhenStopNetworkMonitorStalls() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()

        let monitor = StubAgentNetworkAndWakeMonitor()
        let stopMonitorFinished = DispatchSemaphore(value: 0)
        let stopMonitorEnteredLock = NSLock()
        var stopMonitorEntered = false
        monitor.onStopNetworkMonitor = {
            stopMonitorEnteredLock.withLock { stopMonitorEntered = true }
            defer { stopMonitorFinished.signal() }
            Thread.sleep(forTimeInterval: 2.0)
        }

        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            networkAndWakeMonitor: monitor
        )
        let agent = MacDNSAgent(environment: env)
        defer {
            if stopMonitorEnteredLock.withLock({ stopMonitorEntered }) {
                _ = stopMonitorFinished.wait(timeout: .now() + 5)
            }
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }

        let started = expectation(description: "started before stalled shutdown")
        agent.startResolver { ok in
            XCTAssertTrue(ok)
            started.fulfill()
        }
        wait(for: [started], timeout: 10)

        let startedAt = Date()
        let drained = MacDNSAgent.shutdownServices(of: { agent }, terminationBudget: 0.4)
        let elapsed = Date().timeIntervalSince(startedAt)

        XCTAssertFalse(
            drained,
            "shutdownServices must return false when stopNetworkMonitor stalls past terminationBudget"
        )
        XCTAssertLessThanOrEqual(
            elapsed,
            0.9,
            "shutdownServices must honor 0.4s budget instead of blocking for 2s, took \(elapsed)s"
        )
    }

    func testBlocklistMutationsRefusedWhileDrainingRetiredRollbackIgnoredAndStoppedEditPersists() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        let agent = MacDNSAgent(environment: env)
        defer {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }

        // Establish a deterministic baseline in state.json.
        var baseline = BlocklistSettings(
            enabled: true,
            categories: [],
            dbBasePath: env.blocklistsDir.path
        )
        baseline.setLevel(.normal, for: .adsTracking)
        XCTAssertNotNil(env.blocklistStore.mutate { _ in baseline })

        let startG = expectation(description: "start G")
        agent.startResolver { ok in
            XCTAssertTrue(ok)
            startG.fulfill()
        }
        wait(for: [startG], timeout: 10)
        let genG = ResolverModule.shared.currentSessionGeneration()
        XCTAssertGreaterThan(genG, 0)

        // A delayed history flush makes the stop give up at its deadline, and
        // the finalizer hold keeps G in Draining(G) until the edits are done.
        // The delay alone does not: a finalizer that sends its flush after the
        // delay is reset publishes Stopped within milliseconds.
        XCTAssertTrue(TestResolverHooks.holdDrainFinalizer(true))
        XCTAssertTrue(TestResolverHooks.setHistoryFlushDelayMs(2_000))
        let tightStop = ResolverModule.shared.stop(force: true, deadline: .now() + .milliseconds(150))
        XCTAssertTrue(TestResolverHooks.setHistoryFlushDelayMs(0))
        XCTAssertFalse(tightStop)
        XCTAssertEqual(ResolverModule.shared.lifecycleState(), .draining)

        // 1. updateSettings while Draining(G) must return false and NOT persist to state.json.
        var editedWhileDraining = baseline
        editedWhileDraining.setLevel(.ultimate, for: .adsTracking)
        XCTAssertNotEqual(editedWhileDraining.level(for: .adsTracking), baseline.level(for: .adsTracking))

        let drainingUpdateExp = expectation(description: "updateSettings while Draining(G)")
        var drainingUpdateResult = true
        env.blocklistManager.updateSettings(editedWhileDraining, reloadAfterUpdate: true) { ok in
            drainingUpdateResult = ok
            drainingUpdateExp.fulfill()
        }
        wait(for: [drainingUpdateExp], timeout: 5)

        XCTAssertFalse(drainingUpdateResult, "updateSettings must reply false while resolver is Draining(G)")
        XCTAssertEqual(
            env.blocklistManager.getSettings().level(for: .adsTracking),
            .normal,
            "state.json must not persist edits rejected while Draining(G)"
        )

        // 2. forceBlocklistUpdateResult while Draining(G) must report .sessionRetired (raw code 3, not -1).
        let drainingForceResult = ResolverModule.shared.forceBlocklistUpdateResult(expectedSession: genG)
        XCTAssertTrue(
            drainingForceResult.isSessionRetired,
            "forceBlocklistUpdateResult while Draining(G) must report .sessionRetired (raw 3), got \(drainingForceResult)"
        )

        // Release the hold and let G reach Stopped (0).
        XCTAssertEqual(ResolverModule.shared.lifecycleState(), .draining, "the edits must run while Draining(G)")
        XCTAssertTrue(TestResolverHooks.holdDrainFinalizer(false))
        XCTAssertTrue(ResolverModule.shared.waitUntilStopped(timeoutMs: 5_000))
        XCTAssertTrue(ResolverModule.shared.isStopped())

        // 3. Restart to G+1; retired rollback for oldG must return false and NOT overwrite G+1 settings.
        let startG1 = expectation(description: "start G+1")
        agent.startResolver { ok in
            XCTAssertTrue(ok)
            startG1.fulfill()
        }
        wait(for: [startG1], timeout: 10)
        let genG1 = ResolverModule.shared.currentSessionGeneration()
        XCTAssertGreaterThan(genG1, genG)

        let g1Settings = env.blocklistManager.getSettings()
        var staleRollbackTarget = g1Settings
        staleRollbackTarget.setLevel(.light, for: .adsTracking)
        staleRollbackTarget.enabled = false

        let retiredRollbackResult = env.blocklistManager.rollback(
            from: g1Settings,
            to: staleRollbackTarget,
            expectedSession: genG
        )
        XCTAssertFalse(
            retiredRollbackResult,
            "retired rollback for session G must return false after restart to G+1"
        )
        XCTAssertEqual(
            env.blocklistManager.getSettings().enabled,
            g1Settings.enabled,
            "retired rollback must not overwrite G+1 enabled flag in state.json"
        )
        XCTAssertEqual(
            env.blocklistManager.getSettings().level(for: .adsTracking),
            g1Settings.level(for: .adsTracking),
            "retired rollback must not overwrite G+1 category level in state.json"
        )

        // 4. Stop cleanly to Stopped (0); a legitimate edit while fully Stopped MUST succeed and persist.
        let stopG1 = expectation(description: "stop G+1")
        agent.stopResolverForce(force: false) { ok in
            XCTAssertTrue(ok)
            stopG1.fulfill()
        }
        wait(for: [stopG1], timeout: 10)
        XCTAssertTrue(ResolverModule.shared.isStopped())
        XCTAssertEqual(ResolverModule.shared.currentSessionGeneration(), 0)

        var stoppedEdit = g1Settings
        stoppedEdit.setLevel(.pro, for: .adsTracking)

        let stoppedUpdateExp = expectation(description: "updateSettings while fully Stopped (0)")
        var stoppedUpdateResult = false
        env.blocklistManager.updateSettings(stoppedEdit, reloadAfterUpdate: true) { ok in
            stoppedUpdateResult = ok
            stoppedUpdateExp.fulfill()
        }
        wait(for: [stoppedUpdateExp], timeout: 5)

        XCTAssertTrue(stoppedUpdateResult, "legitimate edit while fully Stopped (0) must succeed")
        XCTAssertEqual(
            env.blocklistManager.getSettings().level(for: .adsTracking),
            .pro,
            "edit made while Stopped (0) must persist to state.json"
        )
        XCTAssertFalse(
            FileManager.default.fileExists(atPath: env.blocklistSettings.path),
            "blocklist settings live only in state.json"
        )
    }

    func testRetiredSessionStampIsSkippedWhileCurrentSessionAfterRestartSucceeds() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        let agent = MacDNSAgent(environment: env)
        defer {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }

        let start1 = expectation(description: "start 1")
        agent.startResolver { ok in
            XCTAssertTrue(ok)
            start1.fulfill()
        }
        wait(for: [start1], timeout: 10)
        let oldSession = ResolverModule.shared.currentSessionGeneration()

        let stop1 = expectation(description: "stop 1")
        agent.stopResolverForce(force: false) { ok in
            XCTAssertTrue(ok)
            stop1.fulfill()
        }
        wait(for: [stop1], timeout: 10)

        // A refresh stamped once its session retired, with no session live,
        // must leave lastUpdated alone. Rust tests the stamp of a retired
        // session racing a live one (`stamp_last_updated_if_current`).
        let staleDate = Date(timeIntervalSince1970: 1_111)
        XCTAssertEqual(TestResolverHooks.stampRefreshForActiveSession(stateFile: env.stateFile, at: staleDate), 0)
        XCTAssertNotEqual(env.blocklistManager.getSettings().lastUpdated, staleDate)

        let start2 = expectation(description: "start 2")
        agent.startResolver { ok in
            XCTAssertTrue(ok)
            start2.fulfill()
        }
        wait(for: [start2], timeout: 10)
        let currentSession = ResolverModule.shared.currentSessionGeneration()
        XCTAssertGreaterThan(currentSession, oldSession)

        // A refresh of the current session is stamped.
        let freshDate = Date(timeIntervalSince1970: 2_222)
        XCTAssertEqual(TestResolverHooks.stampRefreshForActiveSession(stateFile: env.stateFile, at: freshDate), 1)
        XCTAssertEqual(env.blocklistManager.getSettings().lastUpdated, freshDate)

        let stop2 = expectation(description: "stop 2")
        agent.stopResolverForce(force: false) { ok in
            XCTAssertTrue(ok)
            stop2.fulfill()
        }
        wait(for: [stop2], timeout: 10)
    }

    /// `saveFullConfig` holds `state.json.lock` across a resolver stop and
    /// restart. An edit admitted while session G served must not land in G+1
    /// once the lock is released: the session is captured at entry, before the
    /// wait, and revalidated inside the lock.
    func testBlocklistEditAndRollbackWaitingOnStateLockAcrossBackendRestartAreRejected() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        let agent = MacDNSAgent(environment: env)
        defer {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }

        var baseline = BlocklistSettings(
            enabled: true,
            categories: [],
            dbBasePath: env.blocklistsDir.path
        )
        baseline.setLevel(.normal, for: .adsTracking)
        XCTAssertNotNil(env.blocklistStore.mutate { _ in baseline })

        let startG = expectation(description: "start G")
        agent.startResolver { ok in
            XCTAssertTrue(ok)
            startG.fulfill()
        }
        wait(for: [startG], timeout: 10)
        var serving = ResolverModule.shared.currentSessionGeneration()
        XCTAssertGreaterThan(serving, 0)

        let store = MutationEntrySignalingStore(base: env.blocklistStore)
        let manager = BlocklistManager(
            resolver: ResolverModule.shared,
            store: store,
            blocklistsDir: env.blocklistsDir.path
        )
        var disabled = baseline
        disabled.enabled = false
        // Restarts the resolver the way saveFullConfigWithBounce does while it
        // holds state.json.lock, once `submit` is waiting on that lock.
        func restartWhileHoldingStateLock(submit: @escaping () -> Void) throws {
            try ConfigBindings.withStateFileLock(stateFile: env.stateFile) {
                DispatchQueue.global(qos: .userInitiated).async(execute: submit)
                XCTAssertEqual(
                    store.mutationEntered.wait(timeout: .now() + 5),
                    .success,
                    "the mutation must reach the state-file transaction"
                )
                XCTAssertTrue(ResolverModule.shared.stop(force: true))
                try ResolverModule.shared.start(
                    port: env.resolverPort,
                    options: MacDNSAgent.resolverOptions(from: FullConfigNormalizationPolicy.defaults())
                )
                let next = ResolverModule.shared.currentSessionGeneration()
                XCTAssertGreaterThan(next, serving)
                XCTAssertTrue(
                    ResolverModule.shared.configureBlocklist(
                        stateFile: env.stateFile.path,
                        blocklistsDir: env.blocklistsDir.path,
                        expectedSession: next
                    ).isApplied
                )
                serving = next
            }
        }

        // 1. updateSettings admitted while G served.
        let updateDone = expectation(description: "updateSettings across restart")
        var updateResult = true
        try restartWhileHoldingStateLock {
            manager.updateSettings(disabled, reloadAfterUpdate: true) { ok in
                updateResult = ok
                updateDone.fulfill()
            }
        }
        wait(for: [updateDone], timeout: 10)
        XCTAssertFalse(updateResult, "an edit admitted against G must not commit in G+1")
        try assertBlocklistSelection(env, matches: baseline)
        XCTAssertEqual(ResolverModule.shared.currentSessionGeneration(), serving)
        XCTAssertEqual(ResolverModule.shared.lifecycleState(), .serving)

        // 2. A rollback admitted while G+1 served.
        let rollbackDone = expectation(description: "rollback across restart")
        var rollbackResult = true
        let current = manager.getSettings()
        try restartWhileHoldingStateLock {
            rollbackResult = manager.rollback(from: current, to: disabled)
            rollbackDone.fulfill()
        }
        wait(for: [rollbackDone], timeout: 10)
        XCTAssertFalse(rollbackResult, "a rollback admitted against G+1 must not commit in G+2")
        try assertBlocklistSelection(env, matches: baseline)
        XCTAssertEqual(ResolverModule.shared.currentSessionGeneration(), serving)
    }

    func testBlocklistEditWhileDrainingIsRejectedWithoutWaitingOnStateLock() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        let agent = MacDNSAgent(environment: env)
        defer {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }

        var baseline = BlocklistSettings(
            enabled: true,
            categories: [],
            dbBasePath: env.blocklistsDir.path
        )
        baseline.setLevel(.normal, for: .adsTracking)
        XCTAssertNotNil(env.blocklistStore.mutate { _ in baseline })

        let startG = expectation(description: "start G")
        agent.startResolver { ok in
            XCTAssertTrue(ok)
            startG.fulfill()
        }
        wait(for: [startG], timeout: 10)
        let genG = ResolverModule.shared.currentSessionGeneration()
        XCTAssertGreaterThan(genG, 0)

        XCTAssertTrue(TestResolverHooks.holdDrainFinalizer(true))
        XCTAssertTrue(TestResolverHooks.setHistoryFlushDelayMs(2_000))
        XCTAssertFalse(ResolverModule.shared.stop(force: true, deadline: .now() + .milliseconds(150)))
        XCTAssertTrue(TestResolverHooks.setHistoryFlushDelayMs(0))
        XCTAssertEqual(ResolverModule.shared.lifecycleState(), .draining)

        var edited = baseline
        edited.setLevel(.ultimate, for: .adsTracking)

        let updateDone = expectation(description: "updateSettings while Draining")
        var updateResult = true
        try StateFileLock.withExclusiveLock(stateFile: env.stateFile) {
            DispatchQueue.global(qos: .userInitiated).async {
                env.blocklistManager.updateSettings(edited, reloadAfterUpdate: true) { ok in
                    updateResult = ok
                    updateDone.fulfill()
                }
            }
            wait(for: [updateDone], timeout: 2)
        }
        XCTAssertFalse(updateResult, "an edit while Draining must be rejected at entry")
        try assertBlocklistSelection(env, matches: baseline)

        XCTAssertEqual(ResolverModule.shared.lifecycleState(), .draining, "the edit must run while Draining")
        XCTAssertTrue(TestResolverHooks.holdDrainFinalizer(false))
        XCTAssertTrue(ResolverModule.shared.waitUntilStopped(timeoutMs: 5_000))
    }

    /// A stop that lands between the entry reads of the lifecycle state and
    /// the session generation must not admit the edit against session `0`,
    /// which Rust grants again once teardown reaches Stopped.
    func testBlocklistEditWhoseEntryReadsStraddleAStopIsRejected() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        let agent = MacDNSAgent(environment: env)
        let backend = StopBetweenAdmissionReadsBackend()
        defer {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }

        var baseline = BlocklistSettings(
            enabled: true,
            categories: [],
            dbBasePath: env.blocklistsDir.path
        )
        baseline.setLevel(.normal, for: .adsTracking)
        XCTAssertNotNil(env.blocklistStore.mutate { _ in baseline })

        let startG = expectation(description: "start G")
        agent.startResolver { ok in
            XCTAssertTrue(ok)
            startG.fulfill()
        }
        wait(for: [startG], timeout: 10)
        XCTAssertGreaterThan(ResolverModule.shared.currentSessionGeneration(), 0)

        let manager = BlocklistManager(
            resolver: backend,
            store: env.blocklistStore,
            blocklistsDir: env.blocklistsDir.path
        )
        var edited = baseline
        edited.setLevel(.ultimate, for: .adsTracking)

        let updateDone = expectation(description: "updateSettings straddling a stop")
        var updateResult = true
        manager.updateSettings(edited, reloadAfterUpdate: true) { ok in
            updateResult = ok
            updateDone.fulfill()
        }
        wait(for: [updateDone], timeout: 10)
        XCTAssertTrue(backend.stopTriggered, "the stop must land between the entry reads")

        XCTAssertTrue(ResolverModule.shared.waitUntilStopped(timeoutMs: 5_000))
        XCTAssertFalse(updateResult, "an edit whose entry reads straddle a stop must be rejected")
        try assertBlocklistSelection(env, matches: baseline)
    }

    /// The App's Flush Cache made while a restart is still initializing must
    /// reach the session that restart brings up: its restored entries and the
    /// dump they came from are gone by the time the App hears success.
    func testFlushCacheDuringInitializingClearsRestoredCacheAndDumpBeforeReplying() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        let agent = MacDNSAgent(environment: env)
        defer {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }
        let name = "flush-check.private.macdns-test.com"
        let dump = env.resolverPaths.resolverCacheFile

        let startG = expectation(description: "start G")
        agent.startResolver { ok in
            XCTAssertTrue(ok)
            startG.fulfill()
        }
        wait(for: [startG], timeout: 10)
        XCTAssertNotNil(LoopbackDNSQueryClient.sendUDPAQuery(domain: name, port: port))
        guard TestResolverHooks.snapshotCache() > 0 else {
            return XCTFail("the cache dump must hold the looked-up name")
        }
        XCTAssertTrue(ResolverModule.shared.stop(force: true))
        XCTAssertTrue(FileManager.default.fileExists(atPath: dump.path))

        XCTAssertTrue(TestResolverHooks.setInitRestoreDelayMs(600))
        let initDone = expectation(description: "start G+1")
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                try ResolverModule.shared.start(
                    port: env.resolverPort,
                    options: MacDNSAgent.resolverOptions(from: FullConfigNormalizationPolicy.defaults())
                )
            } catch {
                XCTFail("restart failed: \(error)")
            }
            initDone.fulfill()
        }
        let deadline = Date().addingTimeInterval(2)
        while ResolverModule.shared.lifecycleState() != .serving, Date() < deadline {
            Thread.sleep(forTimeInterval: 0.005)
        }
        XCTAssertEqual(ResolverModule.shared.lifecycleState(), .serving)
        XCTAssertEqual(ResolverModule.shared.currentSessionGeneration(), 0, "the flush must start while Initializing")

        let flushed = expectation(description: "flushCache reply")
        var flushResult = false
        var dumpPresentAtReply = true
        var answeredAtReply = false
        var cacheHitsBefore: UInt64?
        var cacheHitsAfter: UInt64?
        agent.flushCache { ok in
            flushResult = ok
            dumpPresentAtReply = FileManager.default.fileExists(atPath: dump.path)
            cacheHitsBefore = ResolverModule.shared.statsSnapshot()?.cacheHits
            answeredAtReply = LoopbackDNSQueryClient.sendUDPAQuery(domain: name, port: port) != nil
            cacheHitsAfter = ResolverModule.shared.statsSnapshot()?.cacheHits
            flushed.fulfill()
        }
        wait(for: [flushed, initDone], timeout: 10)
        TestResolverHooks.resetAll()

        XCTAssertTrue(flushResult)
        XCTAssertFalse(dumpPresentAtReply, "the cache dump must be removed before the flush replies")
        XCTAssertTrue(answeredAtReply)
        XCTAssertNotNil(cacheHitsBefore)
        XCTAssertEqual(
            cacheHitsAfter,
            cacheHitsBefore,
            "the lookup after the flush replies must miss the cache, so the restored entry is gone"
        )
    }

    /// A relaunched Agent can receive Flush Cache before its first Enable. The
    /// dump the previous run left must still be removed, or that Enable
    /// restores the answers the user flushed.
    func testFlushCacheBeforeFirstStartRemovesTheDumpLeftByThePreviousRun() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        let agent = MacDNSAgent(environment: env)
        defer {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            ResolverModule.shared.configurePaths(.live)
        }
        XCTAssertTrue(ResolverModule.shared.stop(force: true))
        let dump = env.resolverPaths.resolverCacheFile
        try FileManager.default.createDirectory(
            at: dump.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("dump from the previous run".utf8).write(to: dump)

        let flushed = expectation(description: "flushCache reply")
        var flushResult = false
        agent.flushCache { ok in
            flushResult = ok
            flushed.fulfill()
        }
        wait(for: [flushed], timeout: 10)

        XCTAssertTrue(flushResult)
        XCTAssertFalse(
            FileManager.default.fileExists(atPath: dump.path),
            "a flush before the first start must remove the dump the next Enable would restore"
        )
    }

    func testSigtermWithOverlappingStopDrainsCleanlyAndRecordsHistory() throws {
        let dylibPath = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let dohServer = try LocalDoHTestServer(tempDir: tempDir)
        let blocklistServer = try LocalBlocklistTestServer(tempDir: tempDir)
        defer {
            dohServer.stop()
            blocklistServer.stop()
        }

        let caFile = tempDir.appendingPathComponent("ca.pem")
        try Data(dohServer.caPEM.utf8).write(to: caFile)

        let result = try runSigtermSubprocess(
            mode: "clean",
            stateRoot: tempDir,
            dylibPath: dylibPath,
            dohURL: dohServer.url,
            dohCAFile: caFile,
            blocklistURL: blocklistServer.baseURL,
            budgetSeconds: 8.0
        )

        XCTAssertEqual(
            result.exitCode,
            EXIT_SUCCESS,
            "SIGTERM with overlapping stop completing drain must exit 0:\n\(result.output)"
        )
        let historyDB = tempDir.appendingPathComponent(PathResolver.queryHistoryDB.lastPathComponent)
        XCTAssertTrue(
            FileManager.default.fileExists(atPath: historyDB.path),
            "query-history.sqlite must exist in tempDir after drained SIGTERM"
        )

        // Verify the lookup was flushed into query-history.sqlite before exit(0).
        let module = ResolverModule(
            paths: AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: 0).resolverPaths
        )
        XCTAssertTrue(
            module.configureHistory(
                QueryHistorySettings(enabled: true, retentionDays: 7, popularCount: 0, popularDays: 7)
            ))
        let queryReq = try QueryHistoryRequest(
            .log(result: .all, query: "sigterm-probe.private.macdns-test.com", limit: 50, beforeId: nil)
        ).encoded()
        let queryResp = String(data: module.queryHistory(queryReq), encoding: .utf8) ?? ""
        XCTAssertTrue(
            queryResp.contains("sigterm-probe.private.macdns-test.com"),
            "flushed history must contain the pre-SIGTERM lookup, got: \(queryResp)"
        )
    }

    func testSigtermWithOverlappingStopExceedingBudgetExitsNonZeroWithinSingleDeadline() throws {
        let dylibPath = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let dohServer = try LocalDoHTestServer(tempDir: tempDir)
        let blocklistServer = try LocalBlocklistTestServer(tempDir: tempDir)
        defer {
            dohServer.stop()
            blocklistServer.stop()
        }

        let caFile = tempDir.appendingPathComponent("ca.pem")
        try Data(dohServer.caPEM.utf8).write(to: caFile)

        let result = try runSigtermSubprocess(
            mode: "timeout",
            stateRoot: tempDir,
            dylibPath: dylibPath,
            dohURL: dohServer.url,
            dohCAFile: caFile,
            blocklistURL: blocklistServer.baseURL,
            budgetSeconds: 0.8
        )

        XCTAssertEqual(
            result.exitCode,
            EXIT_FAILURE,
            "SIGTERM exceeding single absolute deadline must exit 1:\n\(result.output)"
        )
        XCTAssertLessThan(
            result.elapsedSinceSigterm,
            1.35,
            "SIGTERM must exit within a single 0.8s termination budget (< 1.35s, strictly < 2 * 0.8s), took \(result.elapsedSinceSigterm)s"
        )

        let report = try SigtermTimeline.Report(
            contentsOf: tempDir.appendingPathComponent(SigtermTimeline.reportFileName)
        )
        let timeline = report.description
        let firstStart = try XCTUnwrap(report.times("first-stop-start").first, timeline)
        let sigterm = try XCTUnwrap(report.times("sigterm").first, timeline)
        let stopEntries = report.times("stop-entry").filter { $0 >= firstStart }
        let resolverReturns = report.events("resolver-returned")
        let exitEvent = try XCTUnwrap(report.events("exit").first, timeline)
        let sigtermDeadline = sigterm + 0.8

        XCTAssertEqual(
            stopEntries.count,
            3,
            "expected the first stop, SIGTERM joining it and SIGTERM retrying it:\n\(timeline)"
        )
        XCTAssertEqual(
            resolverReturns.map(\.detail),
            ["draining", "draining"],
            "the first stop and the SIGTERM retry must each come back from Rust still Draining:\n\(timeline)"
        )
        guard stopEntries.count == 3, resolverReturns.count == 2 else { return }
        let firstReturn = resolverReturns[0].time
        let retryReturn = resolverReturns[1].time

        XCTAssertLessThanOrEqual(
            firstReturn - firstStart,
            SigtermTimeline.firstStopBudget + 0.25,
            "the first stop must leave Rust at its own short deadline, not after the 4 s flush:\n\(timeline)"
        )
        XCTAssertLessThan(
            stopEntries[1],
            firstReturn,
            "SIGTERM must enter stopAllServices while the first stop is still in flight:\n\(timeline)"
        )
        XCTAssertGreaterThanOrEqual(
            stopEntries[2],
            firstReturn,
            "the SIGTERM retry must start after the first stop handed back Draining:\n\(timeline)"
        )
        // Rust waits on the 4 s flush until the timeout it was given, so the
        // retry's return time is its timeout. A 5,000 ms timeout would return
        // near the flush end, a zero one at once.
        XCTAssertGreaterThanOrEqual(
            retryReturn,
            sigtermDeadline - 0.1,
            "the SIGTERM retry must wait in Rust for the remaining budget:\n\(timeline)"
        )
        XCTAssertLessThanOrEqual(
            retryReturn,
            sigtermDeadline + 0.15,
            "the SIGTERM retry must leave Rust at the SIGTERM deadline, not after a fresh 5 s:\n\(timeline)"
        )
        XCTAssertEqual(exitEvent.detail, "\(EXIT_FAILURE)", timeline)
        XCTAssertLessThanOrEqual(
            exitEvent.time,
            sigtermDeadline + 0.15,
            "SIGTERM must choose its exit code at the single deadline:\n\(timeline)"
        )
    }

    func testSigtermExitsCleanlyWithinBudgetWhenMainQueueIsBlocked() throws {
        let dylibPath = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let dohServer = try LocalDoHTestServer(tempDir: tempDir)
        let blocklistServer = try LocalBlocklistTestServer(tempDir: tempDir)
        defer {
            dohServer.stop()
            blocklistServer.stop()
        }

        let caFile = tempDir.appendingPathComponent("ca.pem")
        try Data(dohServer.caPEM.utf8).write(to: caFile)

        let result = try runSigtermSubprocess(
            mode: "main-blocked",
            stateRoot: tempDir,
            dylibPath: dylibPath,
            dohURL: dohServer.url,
            dohCAFile: caFile,
            blocklistURL: blocklistServer.baseURL,
            budgetSeconds: 0.8
        )

        XCTAssertEqual(
            result.exitCode,
            EXIT_SUCCESS,
            "SIGTERM while DispatchQueue.main is blocked for 3.0s must drain and exit 0:\n\(result.output)"
        )
        XCTAssertLessThan(
            result.elapsedSinceSigterm,
            1.35,
            "SIGTERM must not wait behind a 3.0s blocked main queue (< 1.35s), took \(result.elapsedSinceSigterm)s"
        )
    }

    func testSigtermWhileAgentConstructionIsBlockedOnStateLockExitsFailureWithinBudget() throws {
        let dylibPath = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let lockPath =
            tempDir
            .appendingPathComponent(PathResolver.stateFile.lastPathComponent)
            .appendingPathExtension("lock").path
        let descriptor = open(lockPath, O_CREAT | O_RDWR, S_IRUSR | S_IWUSR)
        guard descriptor >= 0 else {
            XCTFail("open \(lockPath) failed: errno \(errno)")
            return
        }
        defer { close(descriptor) }
        XCTAssertEqual(flock(descriptor, LOCK_EX), 0, "parent must hold state.json.lock")
        defer { flock(descriptor, LOCK_UN) }

        let result = try runSigtermSubprocess(
            mode: "construction-blocked",
            stateRoot: tempDir,
            dylibPath: dylibPath,
            budgetSeconds: 0.8
        )

        XCTAssertEqual(
            result.exitCode,
            EXIT_FAILURE,
            "SIGTERM while agent construction waits on state.json.lock must exit 1:\n\(result.output)"
        )
        XCTAssertLessThan(
            result.elapsedSinceSigterm,
            1.35,
            "SIGTERM must exit within the 0.8s termination budget while agent construction is blocked, took \(result.elapsedSinceSigterm)s"
        )
    }

    func testJoinedStopReportsFalseWhileResolverDrainsAfterLifecycleGenerationChanged() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let license = StopEntryCountingLicenseController()
        let monitor = StubAgentNetworkAndWakeMonitor()
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            licenseAdmission: license,
            networkAndWakeMonitor: monitor
        )
        let agent = MacDNSAgent(environment: env)
        let releaseFirstStop = DispatchSemaphore(value: 0)
        defer {
            releaseFirstStop.signal()
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }

        let started = expectation(description: "started")
        agent.startResolver { ok in
            XCTAssertTrue(ok)
            started.fulfill()
        }
        wait(for: [started], timeout: 10)

        // A history flush delayed past every stop attempt's deadline (the
        // joined stops retry with 5 s each) keeps them all in Draining.
        XCTAssertTrue(TestResolverHooks.setHistoryFlushDelayMs(15_000))

        // Stop 1 gives up on the drain at its deadline and is then held before
        // it finishes, so the next two stops join it.
        let firstStopHeld = DispatchSemaphore(value: 0)
        monitor.onStopNetworkMonitor = { [weak monitor] in
            monitor?.onStopNetworkMonitor = nil
            firstStopHeld.signal()
            _ = releaseFirstStop.wait(timeout: .now() + 10)
        }
        DispatchQueue.global(qos: .userInitiated).async {
            _ = MacDNSAgent.shutdownServices(of: { agent }, terminationBudget: 0.3)
        }
        XCTAssertEqual(firstStopHeld.wait(timeout: .now() + 5), .success, "stop 1 must reach teardown")
        XCTAssertEqual(ResolverModule.shared.lifecycleState(), .draining)

        // Whichever joined stop wakes first retries the stop and bumps the
        // lifecycle generation, so the other one sees a changed generation.
        let entriesBeforeJoin = license.stopEntryCount
        let joinedDone = DispatchGroup()
        let resultsLock = NSLock()
        var joinedResults: [Bool] = []
        for _ in 0..<2 {
            joinedDone.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                agent.stopResolverForce(force: false) { ok in
                    resultsLock.withLock { joinedResults.append(ok) }
                    joinedDone.leave()
                }
            }
        }
        let joinDeadline = Date().addingTimeInterval(5)
        while license.stopEntryCount < entriesBeforeJoin + 2, Date() < joinDeadline {
            Thread.sleep(forTimeInterval: 0.005)
        }
        XCTAssertGreaterThanOrEqual(
            license.stopEntryCount, entriesBeforeJoin + 2, "both stops must join the held stop 1")
        releaseFirstStop.signal()

        XCTAssertEqual(joinedDone.wait(timeout: .now() + 15), .success, "joined stops must reply")
        // The flush read its delay when teardown began, so this only keeps
        // the next test's stops fast.
        XCTAssertTrue(TestResolverHooks.setHistoryFlushDelayMs(0))
        XCTAssertEqual(ResolverModule.shared.lifecycleState(), .draining)
        XCTAssertEqual(
            resultsLock.withLock { joinedResults },
            [false, false],
            "a joined stop must not report success while the resolver is still Draining"
        )

        XCTAssertTrue(ResolverModule.shared.waitUntilStopped(timeoutMs: 20_000))
    }

    // MARK: - Helpers

    /// Compares the selection in state.json, ignoring `lastUpdated`, which a
    /// retired session's refresh may not stamp anyway.
    private func assertBlocklistSelection(
        _ env: AgentTestEnvironment,
        matches expected: BlocklistSettings,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        var persisted = env.blocklistStore.settings()
        var wanted = expected
        persisted.lastUpdated = nil
        wanted.lastUpdated = nil
        XCTAssertEqual(persisted, wanted, "state.json blocklist selection changed", file: file, line: line)
    }

    private var repositoryRoot: URL {
        var url = URL(fileURLWithPath: #filePath)
        for _ in 0..<3 {
            url.deleteLastPathComponent()
        }
        return url
    }

    private func requireDebugDylibPath() throws -> String {
        if let envPath = ProcessInfo.processInfo.environment["MACDNS_TEST_DYLIB_PATH"],
            !envPath.isEmpty,
            FileManager.default.fileExists(atPath: envPath)
        {
            return envPath
        }
        let fallback =
            repositoryRoot
            .appendingPathComponent("rust-resolver/target/debug/libmacdns_resolver.dylib").path
        if FileManager.default.fileExists(atPath: fallback) {
            return fallback
        }
        let message = "Debug libmacdns_resolver.dylib not found; run 'make test-swift' or set MACDNS_TEST_DYLIB_PATH"
        XCTFail(message)
        throw NSError(
            domain: "Fatia0LifecycleAcceptanceTests",
            code: 1,
            userInfo: [NSLocalizedDescriptionKey: message]
        )
    }

    private func waitForLifecycleState(
        _ expected: ResolverLifecycleState,
        timeout: TimeInterval
    ) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if ResolverModule.shared.lifecycleState() == expected {
                return true
            }
            Thread.sleep(forTimeInterval: 0.005)
        }
        return ResolverModule.shared.lifecycleState() == expected
    }

    private func fileModificationDate(_ url: URL) -> Date? {
        (try? FileManager.default.attributesOfItem(atPath: url.path)[.modificationDate]) as? Date
    }

    private func runSigtermSubprocess(
        mode: String,
        stateRoot: URL,
        dylibPath: String,
        dohURL: String = "",
        dohCAFile: URL? = nil,
        blocklistURL: String = "",
        budgetSeconds: Double
    ) throws -> (exitCode: Int32, elapsedSinceSigterm: TimeInterval, output: String) {
        let readyFile = stateRoot.appendingPathComponent("sigterm-ready.txt")
        let xctestExecutable = ProcessInfo.processInfo.arguments[0]
        let bundlePath = Bundle(for: Self.self).bundlePath

        let process = Process()
        process.executableURL = URL(fileURLWithPath: xctestExecutable)
        process.arguments = [
            "-XCTest",
            "MacDNSTests.Fatia0LifecycleAcceptanceTests/testSubprocessSigtermDriver",
            bundlePath,
        ]

        var env = ProcessInfo.processInfo.environment
        env["MACDNS_TEST_DYLIB_PATH"] = dylibPath
        env[Self.sigtermModeEnvKey] = mode
        env[Self.sigtermStateRootEnvKey] = stateRoot.path
        env[Self.sigtermReadyFileEnvKey] = readyFile.path
        env[Self.sigtermDohURLEnvKey] = dohURL
        env[Self.sigtermDohCAFileEnvKey] = dohCAFile?.path ?? ""
        env[Self.sigtermBlocklistURLEnvKey] = blocklistURL
        env[Self.sigtermBudgetEnvKey] = String(budgetSeconds)
        process.environment = env

        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe

        try process.run()

        let waitDeadline = Date().addingTimeInterval(15.0)
        while Date() < waitDeadline {
            if FileManager.default.fileExists(atPath: readyFile.path) || !process.isRunning {
                break
            }
            Thread.sleep(forTimeInterval: 0.005)
        }

        guard process.isRunning else {
            let output = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            XCTFail("SIGTERM subprocess exited prematurely (\(process.terminationStatus)):\n\(output)")
            return (process.terminationStatus, 0, output)
        }

        let sentAt = Date()
        kill(process.processIdentifier, SIGTERM)
        process.waitUntilExit()
        let elapsed = Date().timeIntervalSince(sentAt)
        let output = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        return (process.terminationStatus, elapsed, output)
    }
}

/// Delegates to the real store and signals each time a session-checked
/// mutation is about to wait on `state.json.lock`.
private final class MutationEntrySignalingStore: BlocklistSettingsStore {
    let mutationEntered = DispatchSemaphore(value: 0)
    private let base: BlocklistSettingsStore

    init(base: BlocklistSettingsStore) {
        self.base = base
    }

    var stateFilePath: String { base.stateFilePath }

    func settings() -> BlocklistSettings { base.settings() }

    func mutate(
        expectedSession: UInt64?,
        lastUpdatedPolicy: StateFileStore.BlocklistLastUpdatedPolicy,
        _ transform: (BlocklistSettings) -> BlocklistSettings?
    ) -> BlocklistSettingsMutation {
        if expectedSession != nil {
            mutationEntered.signal()
        }
        return base.mutate(expectedSession: expectedSession, lastUpdatedPolicy: lastUpdatedPolicy, transform)
    }
}

/// Delegates to `ResolverModule.shared`. Right after the first lifecycle read
/// it delays the history flush and starts a stop with a tight deadline, so
/// the resolver is Draining with generation `0` for every later read. A
/// mutation the core is asked to admit first waits for teardown to finish,
/// the way a request that waited on `state.json.lock` would see it.
private final class StopBetweenAdmissionReadsBackend: BlocklistResolverBackend, @unchecked Sendable {
    private let base = ResolverModule.shared
    private let lock = NSLock()
    private var triggered = false

    var stopTriggered: Bool { lock.withLock { triggered } }

    func lifecycleState() -> ResolverLifecycleState {
        let state = base.lifecycleState()
        let first = lock.withLock {
            defer { triggered = true }
            return !triggered
        }
        if first {
            XCTAssertTrue(TestResolverHooks.setHistoryFlushDelayMs(1_000))
            XCTAssertFalse(base.stop(force: true, deadline: .now() + .milliseconds(150)))
            XCTAssertTrue(TestResolverHooks.setHistoryFlushDelayMs(0))
            XCTAssertEqual(base.lifecycleState(), .draining)
        }
        return state
    }

    func currentSessionGeneration() -> UInt64 { base.currentSessionGeneration() }
    func isRunning() -> Bool { base.isRunning() }

    func configureBlocklist(
        stateFile: String,
        blocklistsDir: String?,
        expectedSession: UInt64
    ) -> ResolverModule.SessionBlocklistApplyResult {
        base.configureBlocklist(stateFile: stateFile, blocklistsDir: blocklistsDir, expectedSession: expectedSession)
    }

    func reloadBlocklist(
        stateFile: String?,
        blocklistsDir: String?,
        expectedSession: UInt64
    ) -> ResolverModule.SessionBlocklistApplyResult {
        base.reloadBlocklist(stateFile: stateFile, blocklistsDir: blocklistsDir, expectedSession: expectedSession)
    }

    func forceBlocklistUpdateResult(expectedSession: UInt64) -> ResolverModule.SessionBlocklistUpdateResult {
        base.forceBlocklistUpdateResult(expectedSession: expectedSession)
    }

    func coreAdmissionSession(_ session: UInt64) -> UInt64? {
        XCTAssertTrue(base.waitUntilStopped(timeoutMs: 5_000))
        return base.coreAdmissionSession(session)
    }
}

private final class LockedFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var isSet = false

    var value: Bool { lock.withLock { isSet } }

    func set() {
        lock.withLock { isSet = true }
    }
}

/// Counts `setServicesRunning(false)`, which `stopAllServices()` calls under
/// `lifecycleLock` on entry, so a test knows a concurrent stop has joined the
/// one in flight.
private final class StopEntryCountingLicenseController: AgentLicenseControlling, @unchecked Sendable {
    private let base = StubAgentLicenseController(allowed: true)
    private let lock = NSLock()
    private var stopEntries = 0
    private let onStopEntry: (() -> Void)?

    init(onStopEntry: (() -> Void)? = nil) {
        self.onStopEntry = onStopEntry
    }

    var stopEntryCount: Int { lock.withLock { stopEntries } }

    var onStatusChange: ((LicenseStatus, Bool) -> Void)? {
        get { base.onStatusChange }
        set { base.onStatusChange = newValue }
    }

    func cachedServiceAllowed() -> Bool { base.cachedServiceAllowed() }

    func ensureValidLicense() async -> Bool { await base.ensureValidLicense() }

    func setServicesRunning(_ running: Bool) {
        if !running {
            lock.withLock { stopEntries += 1 }
            onStopEntry?()
        }
        base.setServicesRunning(running)
    }

    func getLicenseInfo() async -> LicenseInfo { await base.getLicenseInfo() }

    func activateLicense(key: String) async -> LicenseActivationResult {
        await base.activateLicense(key: key)
    }


    func validateLicense() async -> LicenseInfo { await base.validateLicense() }
}

/// Timeline of the SIGTERM budget-exhausted subprocess, on one monotonic clock.
/// It sees the production path only through the seams the isolated
/// environment already injects: `setServicesRunning(false)`, which
/// `stopAllServices` calls under `lifecycleLock` on entry and again when a
/// joined stop retries, and `stopNetworkMonitor()`, which `stopAllServices`
/// calls right after `ResolverModule.stop(force:deadline:)` returns.
/// The Rust join path of `dns_shutdown_with_timeout` logs nothing, so the
/// retry's return time is what shows the timeout it was given.
private final class SigtermTimeline: @unchecked Sendable {
    static let reportFileName = "sigterm-timeline.txt"
    static let firstStopBudget: TimeInterval = 0.4

    struct Event {
        let name: String
        let time: TimeInterval
        let detail: String
    }

    /// The child's timeline as read back by the parent test.
    struct Report: CustomStringConvertible {
        let events: [Event]

        init(contentsOf url: URL) throws {
            let text = try String(contentsOf: url, encoding: .utf8)
            events = text.split(separator: "\n").compactMap { line in
                let fields = line.split(separator: " ", maxSplits: 2).map(String.init)
                guard fields.count >= 2, let time = TimeInterval(fields[1]) else { return nil }
                return Event(name: fields[0], time: time, detail: fields.count > 2 ? fields[2] : "")
            }
        }

        func events(_ name: String) -> [Event] { events.filter { $0.name == name } }

        func times(_ name: String) -> [TimeInterval] { events(name).map(\.time) }

        var description: String {
            events.map { String(format: "%.3f %@ %@", $0.time, $0.name, $0.detail) }
                .joined(separator: "\n")
        }
    }

    private let lock = NSLock()
    private let origin = DispatchTime.now().uptimeNanoseconds
    private var events: [Event] = []
    let monitor = StubAgentNetworkAndWakeMonitor()
    private(set) lazy var licenseAdmission = StopEntryCountingLicenseController { [unowned self] in
        record("stop-entry")
    }

    init() {
        monitor.onStopNetworkMonitor = { [unowned self] in
            record("resolver-returned", detail: "\(ResolverModule.shared.lifecycleState())")
        }
    }

    func record(_ name: String, detail: String = "") {
        let time = TimeInterval(DispatchTime.now().uptimeNanoseconds - origin) / 1e9
        lock.withLock { events.append(Event(name: name, time: time, detail: detail)) }
    }

    /// Records the exit code SIGTERM chose, then gives the retry's Rust call
    /// a short grace to come back before the report is written, so a retry
    /// held past the deadline shows up as missing instead of racing exit.
    func finish(exitCode: Int32, writingTo url: URL) {
        record("exit", detail: "\(exitCode)")
        let graceEnd = Date().addingTimeInterval(0.3)
        while lock.withLock({ events.filter { $0.name == "resolver-returned" }.count }) < 2,
            Date() < graceEnd
        {
            Thread.sleep(forTimeInterval: 0.005)
        }
        let text = lock.withLock {
            events.map { "\($0.name) \($0.time) \($0.detail)" }.joined(separator: "\n")
        }
        try? Data(text.utf8).write(to: url, options: .atomic)
    }
}
