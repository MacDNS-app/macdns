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
    private typealias SetBlocklistBaseUrlFn = @convention(c) (UnsafePointer<CChar>?) -> Int32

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

    static func setBlocklistBaseURL(_ url: String) -> Bool {
        guard let fn: SetBlocklistBaseUrlFn = CoreDylib.shared.symbol("dns_test_set_blocklist_base_url")
        else {
            return false
        }
        return url.withCString { fn($0) == 1 }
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

/// Minimal loopback UDP DNS query client for the lifecycle acceptance tests.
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
}

/// The SIGTERM path of Swift `EntryPoint`, in a clean subprocess: the
/// production signal sources run on their own termination queue, install
/// without constructing the Agent, and choose the exit code within the
/// termination budget. How a shutdown joins or retries an overlapping stop is
/// the engine's (`macdns-agent/tests/engine_tests.rs`).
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

        switch mode {
        case "construction-blocked":
            runConstructionBlockedSigtermDriver(stateRoot: stateRoot, readyPath: readyPath, budget: budget)
        case "main-blocked":
            try runMainBlockedSigtermDriver(stateRoot: stateRoot, readyPath: readyPath, budget: budget)
        default:
            exit(95)
        }
    }

    /// Services run through the engine (`test_license_allowed`), then the
    /// main queue blocks for 3.0 s right before SIGTERM arrives, which proves
    /// termination runs on its dedicated queue rather than `.main`.
    private func runMainBlockedSigtermDriver(stateRoot: URL, readyPath: String, budget: Double) throws {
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
        let agent = MacDNSAgent(
            environment: AgentTestEnvironment.isolated(stateRoot: stateRoot, resolverPort: port, licensed: true)
        )

        let started = DispatchSemaphore(value: 0)
        var didStart = false
        agent.startResolver { ok in
            didStart = ok
            started.signal()
        }
        _ = started.wait(timeout: .now() + 10)
        guard didStart else { exit(91) }

        // A lookup answered through the loopback DoH upstream proves the
        // engine serves on `port`.
        let reply = LoopbackDNSQueryClient.sendUDPAQuery(
            domain: "sigterm-probe.private.macdns-test.com",
            port: port
        )
        guard let reply, (reply[3] & 0x0F) == 0 else { exit(93) }

        // Install the real production SIGTERM/SIGINT handler from EntryPoint.swift.
        let signalSources = AgentMain.installTerminationSignalSources(
            for: agent,
            terminationBudget: budget
        )
        Self.retainedTerminationSources = signalSources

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
    }

    /// The parent holds `state.json.lock`, so constructing the agent blocks in
    /// the engine's launch bootstrap the way a launching agent blocks behind the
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

    // MARK: - Swift EntryPoint SIGTERM subprocess tests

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

    // MARK: - Helpers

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

private final class LockedFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var isSet = false

    var value: Bool { lock.withLock { isSet } }

    func set() {
        lock.withLock { isSet = true }
    }
}
