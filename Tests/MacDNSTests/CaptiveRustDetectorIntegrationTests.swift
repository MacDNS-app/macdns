// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

private typealias CaptiveSetProbeURLFn = @convention(c) (UnsafePointer<CChar>?) -> Int32
private typealias CaptiveSetIntervalsMsFn = @convention(c) (UInt64, UInt64, UInt64) -> Int32
private typealias CaptiveSetNetworkDNSProbePortFn = @convention(c) (UInt16) -> Int32
private typealias CaptiveSetWarmupMsFn = @convention(c) (UInt64) -> Int32

private let captiveTestEventCallback: CaptiveBindings.CaptiveEventCallbackFn = {
    eventKind, oldCode, newCode, probeGen, lifecycleGen, diagnostics in
    let epoch = CaptiveFFITestDetector.shared.currentDispatchEpoch()
    DispatchQueue.main.async {
        CaptiveFFITestDetector.shared.handleRustEvent(
            eventKind: eventKind,
            oldCode: oldCode,
            newCode: newCode,
            probeGen: probeGen,
            lifecycleGen: lifecycleGen,
            diagnostics: diagnostics,
            capturedEpoch: epoch
        )
    }
}

private let captiveTestDhcpRefreshCallback: CaptiveBindings.CaptiveDHCPRefreshCallbackFn = {
    CaptiveFFITestDetector.shared.refreshDHCPServersForProbe()
}

/// File-private test harness wrapping the `captive_ffi` C exports so all 6
/// integration tests keep exercising `captive_ffi` directly after
/// `CaptivePortalDetector.swift` moved into Rust `AgentEngine`.
private final class CaptiveFFITestDetector: AgentCaptivePortalDetecting {
    static let shared = CaptiveFFITestDetector()

    weak var delegate: CaptivePortalDetectorDelegate?

    private let dhcpServersProviderLock = NSLock()
    private var dhcpServersProvider: (() -> [String])?
    private let eventDeliveryLock = NSLock()
    private var dispatchEpoch: UInt64 = 0
    private var callbacksInstalled = false

    private init() {
        ensureCallbacksRegistered()
    }

    func setDHCPServersProviderForTesting(_ provider: (() -> [String])?) {
        dhcpServersProviderLock.withLock { dhcpServersProvider = provider }
    }

    fileprivate func refreshDHCPServersForProbe() {
        let provider = dhcpServersProviderLock.withLock { dhcpServersProvider }
        let servers = provider?() ?? []
        _ = CaptiveBindings.setDHCPServers(servers)
    }

    private func ensureCallbacksRegistered() {
        let alreadyInstalled = eventDeliveryLock.withLock { callbacksInstalled }
        guard !alreadyInstalled else { return }
        let eventOK = CaptiveBindings.setEventCallback(captiveTestEventCallback)
        let dhcpOK = CaptiveBindings.setDHCPRefreshCallback(captiveTestDhcpRefreshCallback)
        if eventOK && dhcpOK {
            eventDeliveryLock.withLock { callbacksInstalled = true }
        }
    }

    func currentDispatchEpoch() -> UInt64 {
        eventDeliveryLock.withLock { dispatchEpoch }
    }

    func invalidateForNetworkTransition() {
        eventDeliveryLock.withLock {
            dispatchEpoch &+= 1
            _ = CaptiveBindings.invalidateNetwork()
            dispatchEpoch &+= 1
        }
    }

    func supersedePendingCallbacks() {
        eventDeliveryLock.withLock {
            dispatchEpoch &+= 1
            _ = CaptiveBindings.supersedePendingProbes()
            dispatchEpoch &+= 1
        }
    }

    func getCurrentStatus() -> CaptivePortalStatus {
        switch CaptiveBindings.getStatus() {
        case 1: return .normal
        case 2: return .captive
        case 3: return .dnsIntercepted
        default: return .unknown
        }
    }

    func forceRecheck(
        trigger: CaptivePortalRecheckTrigger,
        callbackLifecycleGeneration: UInt64
    ) {
        ensureCallbacksRegistered()
        refreshDHCPServersForProbe()
        eventDeliveryLock.withLock {
            dispatchEpoch &+= 1
            _ = CaptiveBindings.forceRecheck(
                trigger: trigger.ffiCode,
                lifecycleGeneration: callbackLifecycleGeneration
            )
        }
    }

    func scheduleRetryAfterResolverPreparationFailure(
        callbackLifecycleGeneration: UInt64,
        failureCount: Int,
        maxFailures: Int
    ) {
        ensureCallbacksRegistered()
        eventDeliveryLock.withLock {
            dispatchEpoch &+= 1
            _ = CaptiveBindings.schedulePrepRetry(
                lifecycleGeneration: callbackLifecycleGeneration,
                failureCount: Int32(clamping: failureCount),
                maxFailures: Int32(clamping: maxFailures)
            )
        }
    }

    func handleRustEvent(
        eventKind: Int32,
        oldCode: Int32,
        newCode: Int32,
        probeGen: UInt64,
        lifecycleGen: UInt64,
        diagnostics _: UInt64,
        capturedEpoch: UInt64
    ) {
        eventDeliveryLock.withLock {
            guard
                dispatchEpoch == capturedEpoch,
                CaptiveBindings.currentProbeGeneration() == probeGen
            else { return }
            switch eventKind {
            case 1:
                guard let newOutcome = Self.decodeOutcome(newCode) else { return }
                let oldOutcome = Self.decodeOutcome(oldCode)
                delegate?.captiveConnectivityOutcomeConfirmed(
                    from: oldOutcome,
                    to: newOutcome,
                    callbackLifecycleGeneration: lifecycleGen
                )
            case 2:
                delegate?.captivePortalResolverPreparationRequested(
                    probeGeneration: probeGen,
                    callbackLifecycleGeneration: lifecycleGen
                )
            default:
                break
            }
        }
    }

    private static func decodeOutcome(_ code: Int32) -> CaptiveConnectivityOutcome? {
        switch code {
        case 0: return .healthy
        case 1: return .captive
        case 2: return .compatibilityRequired(portalCleared: false)
        case 3: return .compatibilityRequired(portalCleared: true)
        default: return nil
        }
    }
}

final class AtomicIntBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Int

    init(_ value: Int = 0) {
        self.value = value
    }

    @discardableResult
    func increment() -> Int {
        lock.withLock {
            value += 1
            return value
        }
    }

    func set(_ newValue: Int) {
        lock.withLock { value = newValue }
    }

    func get() -> Int {
        lock.withLock { value }
    }
}

/// Minimal loopback UDP DNS server returning NOERROR A `198.51.100.1` for any
/// single-question query, used to test the real Rust DHCP network-DNS probe.
private final class LoopbackUDPDNSResponder: @unchecked Sendable {
    private let fd: Int32
    let port: UInt16
    private let stopped = AtomicIntBox(0)
    private let queryCount = AtomicIntBox(0)
    private var thread: Thread?

    init() throws {
        let sock = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard sock >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(sock, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindResult == 0 else {
            let err = errno
            Darwin.close(sock)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }

        var tv = timeval(tv_sec: 0, tv_usec: 100_000)
        _ = withUnsafePointer(to: &tv) { ptr in
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, ptr, socklen_t(MemoryLayout<timeval>.size))
        }

        var bound = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                getsockname(sock, sa, &boundLen)
            }
        }

        self.fd = sock
        self.port = UInt16(bigEndian: bound.sin_port)

        let worker = Thread { [weak self] in
            self?.serveLoop()
        }
        worker.name = "LoopbackUDPDNSResponder"
        self.thread = worker
        worker.start()
    }

    var receivedQueries: Int {
        queryCount.get()
    }

    func stop() {
        _ = stopped.increment()
        Darwin.close(fd)
    }

    private func serveLoop() {
        var buf = [UInt8](repeating: 0, count: 1500)
        while stopped.get() == 0 {
            var peer = sockaddr_storage()
            var peerLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let n = withUnsafeMutablePointer(to: &peer) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    recvfrom(fd, &buf, buf.count, 0, sa, &peerLen)
                }
            }
            if n < 12 {
                continue
            }
            _ = queryCount.increment()
            guard let reply = Self.buildAResponse(for: Array(buf[0..<n])) else {
                continue
            }
            _ = reply.withUnsafeBytes { raw in
                withUnsafePointer(to: &peer) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        sendto(fd, raw.baseAddress, raw.count, 0, sa, peerLen)
                    }
                }
            }
        }
    }

    private static func buildAResponse(for query: [UInt8]) -> [UInt8]? {
        guard query.count >= 17 else { return nil }
        var idx = 12
        while idx < query.count && query[idx] != 0 {
            let labelLen = Int(query[idx])
            idx += 1 + labelLen
        }
        guard idx + 5 <= query.count else { return nil }
        let questionEnd = idx + 5

        var response: [UInt8] = [
            query[0], query[1],
            0x81, 0x80,
            0x00, 0x01,
            0x00, 0x01,
            0x00, 0x00,
            0x00, 0x00,
        ]
        response.append(contentsOf: query[12..<questionEnd])
        response.append(contentsOf: [
            0xC0, 0x0C,
            0x00, 0x01,
            0x00, 0x01,
            0x00, 0x00, 0x00, 0x3C,
            0x00, 0x04,
            198, 51, 100, 1,
        ])
        return response
    }
}

private final class RecordingCaptiveDetectorDelegate: CaptivePortalDetectorDelegate {
    struct ConfirmedEvent: Equatable {
        let oldOutcome: CaptiveConnectivityOutcome?
        let newOutcome: CaptiveConnectivityOutcome
        let lifecycleGeneration: UInt64
    }

    struct PrepEvent: Equatable {
        let probeGeneration: UInt64
        let lifecycleGeneration: UInt64
    }

    var onConfirmed: ((ConfirmedEvent) -> Void)?
    var onPrepRequested: ((PrepEvent) -> Void)?
    private(set) var confirmedEvents: [ConfirmedEvent] = []
    private(set) var prepEvents: [PrepEvent] = []

    func captiveConnectivityOutcomeConfirmed(
        from oldOutcome: CaptiveConnectivityOutcome?,
        to newOutcome: CaptiveConnectivityOutcome,
        callbackLifecycleGeneration: UInt64
    ) {
        let event = ConfirmedEvent(
            oldOutcome: oldOutcome,
            newOutcome: newOutcome,
            lifecycleGeneration: callbackLifecycleGeneration
        )
        confirmedEvents.append(event)
        onConfirmed?(event)
    }

    func captivePortalResolverPreparationRequested(
        probeGeneration: UInt64,
        callbackLifecycleGeneration: UInt64
    ) {
        let event = PrepEvent(
            probeGeneration: probeGeneration,
            lifecycleGeneration: callbackLifecycleGeneration
        )
        prepEvents.append(event)
        onPrepRequested?(event)
    }
}

final class CaptiveRustDetectorIntegrationTests: XCTestCase {
    private func setProbeURL(_ url: String?, file: StaticString = #filePath, line: UInt = #line) throws {
        let fn: CaptiveSetProbeURLFn = try XCTUnwrap(
            CoreDylib.shared.symbol("dns_test_captive_set_probe_url"),
            "debug dylib must export dns_test_captive_set_probe_url",
            file: file,
            line: line
        )
        let rc: Int32
        if let url {
            rc = url.withCString { fn($0) }
        } else {
            rc = fn(nil)
        }
        XCTAssertEqual(rc, 1, "dns_test_captive_set_probe_url failed", file: file, line: line)
    }

    private func setIntervalsMs(
        det: UInt64,
        retry: UInt64,
        poll: UInt64,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let fn: CaptiveSetIntervalsMsFn = try XCTUnwrap(
            CoreDylib.shared.symbol("dns_test_captive_set_intervals_ms"),
            "debug dylib must export dns_test_captive_set_intervals_ms",
            file: file,
            line: line
        )
        XCTAssertEqual(
            fn(det, retry, poll),
            1,
            "dns_test_captive_set_intervals_ms failed",
            file: file,
            line: line
        )
    }

    private func setNetworkDNSProbePort(
        _ port: UInt16,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let fn: CaptiveSetNetworkDNSProbePortFn = try XCTUnwrap(
            CoreDylib.shared.symbol("dns_test_captive_set_network_dns_probe_port"),
            "debug dylib must export dns_test_captive_set_network_dns_probe_port",
            file: file,
            line: line
        )
        XCTAssertEqual(
            fn(port),
            1,
            "dns_test_captive_set_network_dns_probe_port failed",
            file: file,
            line: line
        )
    }

    private func setWarmupMs(
        _ ms: UInt64,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let fn: CaptiveSetWarmupMsFn = try XCTUnwrap(
            CoreDylib.shared.symbol("dns_test_captive_set_warmup_ms"),
            "debug dylib must export dns_test_captive_set_warmup_ms",
            file: file,
            line: line
        )
        XCTAssertEqual(
            fn(ms),
            1,
            "dns_test_captive_set_warmup_ms failed",
            file: file,
            line: line
        )
    }

    private func resetCaptiveTestHooks() {
        if let fn: CaptiveSetProbeURLFn = CoreDylib.shared.symbol("dns_test_captive_set_probe_url") {
            _ = fn(nil)
        }
        if let fn: CaptiveSetIntervalsMsFn = CoreDylib.shared.symbol("dns_test_captive_set_intervals_ms") {
            _ = fn(0, 0, 0)
        }
        if let fn: CaptiveSetNetworkDNSProbePortFn = CoreDylib.shared.symbol(
            "dns_test_captive_set_network_dns_probe_port"
        ) {
            _ = fn(0)
        }
        if let fn: CaptiveSetWarmupMsFn = CoreDylib.shared.symbol("dns_test_captive_set_warmup_ms") {
            _ = fn(UInt64.max)
        }
        CaptiveFFITestDetector.shared.setDHCPServersProviderForTesting(nil)
    }

    func testCaptiveRedirectConfirmsCaptiveAndInvalidateResetsToUnknown() throws {
        let server = try LoopbackHTTPTestServer { _ in
            .reply(
                status: 302,
                headers: ["Location": "http://portal.example/login"],
                body: Data()
            )
        }
        let detector = CaptiveFFITestDetector.shared
        let delegate = RecordingCaptiveDetectorDelegate()

        defer {
            detector.invalidateForNetworkTransition()
            detector.delegate = nil
            resetCaptiveTestHooks()
            server.stop()
            _ = ResolverModule.shared.stop(force: true)
        }

        detector.invalidateForNetworkTransition()
        try setProbeURL(server.baseURL.appendingPathComponent("hotspot-detect.html").absoluteString)
        try setIntervalsMs(det: 50, retry: 50, poll: 500)

        let confirmed = expectation(description: "captive outcome confirmed")
        var fulfilled = false
        delegate.onConfirmed = { event in
            if !fulfilled, event.newOutcome == .captive, event.lifecycleGeneration == 101 {
                fulfilled = true
                confirmed.fulfill()
            }
        }
        detector.delegate = delegate

        detector.forceRecheck(
            trigger: .networkConfiguration,
            callbackLifecycleGeneration: 101
        )
        wait(for: [confirmed], timeout: 5.0)

        XCTAssertEqual(detector.getCurrentStatus(), .captive)
        XCTAssertGreaterThanOrEqual(server.recordedRequests().count, 2)

        detector.invalidateForNetworkTransition()
        XCTAssertEqual(detector.getCurrentStatus(), .unknown)
    }

    func testNormalHTTPWithStoppedResolverRequestsResolverPreparation() throws {
        let successBody = Data("<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>".utf8)
        let server = try LoopbackHTTPTestServer { _ in
            .reply(
                status: 200,
                headers: ["Content-Type": "text/html"],
                body: successBody
            )
        }
        let detector = CaptiveFFITestDetector.shared
        let delegate = RecordingCaptiveDetectorDelegate()

        defer {
            detector.invalidateForNetworkTransition()
            detector.delegate = nil
            resetCaptiveTestHooks()
            server.stop()
            _ = ResolverModule.shared.stop(force: true)
        }

        XCTAssertTrue(ResolverModule.shared.stop(force: true))
        XCTAssertTrue(ResolverModule.shared.isStopped())

        detector.invalidateForNetworkTransition()
        try setProbeURL(server.baseURL.appendingPathComponent("hotspot-detect.html").absoluteString)
        try setIntervalsMs(det: 50, retry: 50, poll: 500)

        let prepRequested = expectation(description: "resolver preparation requested")
        var fulfilled = false
        delegate.onPrepRequested = { event in
            if !fulfilled, event.lifecycleGeneration == 202 {
                fulfilled = true
                prepRequested.fulfill()
            }
        }
        detector.delegate = delegate

        detector.forceRecheck(
            trigger: .serviceStart,
            callbackLifecycleGeneration: 202
        )
        wait(for: [prepRequested], timeout: 5.0)

        let firstPrep = try XCTUnwrap(delegate.prepEvents.first)
        XCTAssertEqual(firstPrep.lifecycleGeneration, 202)
        XCTAssertGreaterThan(firstPrep.probeGeneration, 0)
    }

    func testNormalHTTPWithRunningLocalDoHResolverConfirmsHealthy() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("macdns-captive-rust-int-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let blocklistsDir = tempDir.appendingPathComponent("blocklists")
        try FileManager.default.createDirectory(at: blocklistsDir, withIntermediateDirectories: true)

        let previousPaths = ResolverModule.shared.currentPaths
        let isolatedPaths = ResolverModule.Paths(
            resolverCacheFile: tempDir.appendingPathComponent("resolver-cache.bin"),
            queryHistoryDB: tempDir.appendingPathComponent("query-history.sqlite"),
            stateFile: tempDir.appendingPathComponent("state.json"),
            blocklistsDir: blocklistsDir
        )

        let dohServer = try LocalDoHTestServer(tempDir: tempDir)
        let successBody = Data("<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>".utf8)
        let httpServer = try LoopbackHTTPTestServer { _ in
            .reply(
                status: 200,
                headers: ["Content-Type": "text/html"],
                body: successBody
            )
        }
        let detector = CaptiveFFITestDetector.shared
        let delegate = RecordingCaptiveDetectorDelegate()

        defer {
            detector.invalidateForNetworkTransition()
            detector.delegate = nil
            resetCaptiveTestHooks()
            httpServer.stop()
            _ = ResolverModule.shared.stop(force: true)
            ResolverModule.shared.configurePaths(previousPaths)
            TestResolverHooks.resetAll()
            dohServer.stop()
            try? FileManager.default.removeItem(at: tempDir)
        }

        XCTAssertTrue(ResolverModule.shared.stop(force: true))
        ResolverModule.shared.configurePaths(isolatedPaths)
        XCTAssertTrue(
            TestResolverHooks.setLocalDoHUpstream(url: dohServer.url, caPEM: dohServer.caPEM)
        )
        try ResolverModule.shared.start(port: 0)

        detector.invalidateForNetworkTransition()
        try setProbeURL(httpServer.baseURL.appendingPathComponent("hotspot-detect.html").absoluteString)
        try setIntervalsMs(det: 50, retry: 50, poll: 500)

        let healthy = expectation(description: "healthy outcome confirmed")
        var fulfilled = false
        delegate.onConfirmed = { event in
            if !fulfilled, event.newOutcome == .healthy, event.lifecycleGeneration == 303 {
                fulfilled = true
                healthy.fulfill()
            }
        }
        detector.delegate = delegate

        detector.forceRecheck(
            trigger: .serviceStart,
            callbackLifecycleGeneration: 303
        )
        wait(for: [healthy], timeout: 10.0)

        XCTAssertEqual(detector.getCurrentStatus(), .normal)
        XCTAssertTrue(
            delegate.confirmedEvents.contains(where: {
                $0.newOutcome == .healthy && $0.lifecycleGeneration == 303
            })
        )
    }

    func testStaleProbeGenerationDiscardedAfterInvalidationNeverConfirms() throws {
        let probeStarted = DispatchSemaphore(value: 0)
        let releaseProbe = DispatchSemaphore(value: 0)
        let requestCount = AtomicIntBox(0)
        let successBody = Data("<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>".utf8)
        let server = try LoopbackHTTPTestServer { _ in
            if requestCount.increment() == 1 {
                probeStarted.signal()
                _ = releaseProbe.wait(timeout: .now() + 5.0)
            }
            return .reply(
                status: 200,
                headers: ["Content-Type": "text/html"],
                body: successBody
            )
        }
        let detector = CaptiveFFITestDetector.shared
        let delegate = RecordingCaptiveDetectorDelegate()

        defer {
            releaseProbe.signal()
            detector.invalidateForNetworkTransition()
            detector.delegate = nil
            resetCaptiveTestHooks()
            server.stop()
            _ = ResolverModule.shared.stop(force: true)
        }

        detector.invalidateForNetworkTransition()
        try setProbeURL(server.baseURL.appendingPathComponent("hotspot-detect.html").absoluteString)
        try setIntervalsMs(det: 50, retry: 50, poll: 500)
        detector.delegate = delegate

        detector.forceRecheck(
            trigger: .networkConfiguration,
            callbackLifecycleGeneration: 404
        )
        XCTAssertEqual(
            probeStarted.wait(timeout: .now() + 5.0),
            .success,
            "first HTTP probe must reach the loopback server"
        )

        // Invalidate while the probe is suspended on the HTTP server.
        detector.invalidateForNetworkTransition()
        releaseProbe.signal()

        // Allow any stale callback to drain; none may be delivered.
        let drained = expectation(description: "wait for stale probe drain")
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.3) {
            drained.fulfill()
        }
        wait(for: [drained], timeout: 2.0)

        XCTAssertTrue(delegate.confirmedEvents.isEmpty)
        XCTAssertTrue(delegate.prepEvents.isEmpty)
        XCTAssertEqual(detector.getCurrentStatus(), .unknown)
    }

    func testCompatibilityRequiredWithFreshDHCPProbeEnablesForwardingOnRealAgent() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("macdns-captive-agent-e2e-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        let previousPaths = ResolverModule.shared.currentPaths
        let resolverPort = try AgentTestEnvironment.allocateFreeLoopbackPort()
        // Create a real LocalDoHTestServer for a valid test CA PEM, then stop
        // it immediately so direct DoH fails deterministically against the
        // closed loopback port.
        let stoppedDoHServer = try LocalDoHTestServer(tempDir: tempDir)
        let unreachableDoHURL = stoppedDoHServer.url
        let unreachableDoHCAPEM = stoppedDoHServer.caPEM
        stoppedDoHServer.stop()
        let udpDNS = try LoopbackUDPDNSResponder()
        let successBody = Data("<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>".utf8)
        let httpServer = try LoopbackHTTPTestServer { _ in
            .reply(
                status: 200,
                headers: ["Content-Type": "text/html"],
                body: successBody
            )
        }
        let blocklistServer = try LoopbackHTTPTestServer { _ in
            .reply(status: 200, headers: ["Content-Type": "text/plain"], body: Data())
        }

        let dhcpRefreshCount = AtomicIntBox(0)
        let detector = CaptiveFFITestDetector.shared
        let monitor = StubAgentNetworkAndWakeMonitor(
            isConnected: true,
            networkIdentity: "wifi-doh-blocked",
            dhcpDNSServers: ["127.0.0.1"]
        )
        let readyGate = IsolatedNetworkReadyGate(initiallyOpen: false)
        let readyCount = AtomicIntBox(0)

        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: resolverPort,
            captivePortalDetector: detector,
            networkReadyGate: readyGate.workGate,
            onNetworkReady: { _ in
                _ = readyCount.increment()
            },
            networkAndWakeMonitor: monitor
        )

        var agent: MacDNSAgent?

        defer {
            if let agent {
                let stopSem = DispatchSemaphore(value: 0)
                agent.stopResolverForce(force: true) { _ in stopSem.signal() }
                _ = stopSem.wait(timeout: .now() + 5.0)
            }
            detector.invalidateForNetworkTransition()
            detector.delegate = nil
            resetCaptiveTestHooks()
            udpDNS.stop()
            httpServer.stop()
            blocklistServer.stop()
            _ = ResolverModule.shared.stop(force: true)
            ResolverModule.shared.configurePaths(previousPaths)
            TestResolverHooks.resetAll()
            try? FileManager.default.removeItem(at: tempDir)
        }

        XCTAssertTrue(ResolverModule.shared.stop(force: true))
        XCTAssertTrue(
            TestResolverHooks.setLocalDoHUpstream(
                url: unreachableDoHURL,
                caPEM: unreachableDoHCAPEM
            )
        )
        XCTAssertTrue(
            TestResolverHooks.setBlocklistBaseURL(blocklistServer.baseURL.absoluteString)
        )

        detector.invalidateForNetworkTransition()
        // Return empty servers on the initial `forceRecheck` push (call 1) and
        // `["127.0.0.1"]` only on subsequent calls so the test fails unless
        // Rust invokes its on-demand DHCP refresh callback right before probing
        // network DNS.
        detector.setDHCPServersProviderForTesting {
            let n = dhcpRefreshCount.increment()
            return n == 1 ? [] : ["127.0.0.1"]
        }
        try setProbeURL(httpServer.baseURL.appendingPathComponent("hotspot-detect.html").absoluteString)
        try setIntervalsMs(det: 50, retry: 50, poll: 500)
        try setNetworkDNSProbePort(udpDNS.port)
        try setWarmupMs(0)

        let createdAgent = MacDNSAgent(environment: env)
        agent = createdAgent

        let enableSem = DispatchSemaphore(value: 0)
        let enabledBox = AtomicIntBox(0)
        createdAgent.startResolver { success in
            if success { _ = enabledBox.increment() }
            enableSem.signal()
        }
        XCTAssertEqual(enableSem.wait(timeout: .now() + 10.0), .success)
        XCTAssertEqual(enabledBox.get(), 1, "isolated MacDNSAgent must start resolver")

        // Pump RunLoop.main so CaptivePortalDetector's main-queue event
        // dispatch delivers the confirmed CompatibilityRequired transition to
        // the real MacDNSAgent.
        let deadline = Date().addingTimeInterval(10.0)
        var observedForwarding = false
        while Date() < deadline {
            RunLoop.current.run(mode: .default, before: Date().addingTimeInterval(0.05))
            let sem = DispatchSemaphore(value: 0)
            var snapshotData: Data?
            createdAgent.getRuntimeState { data in
                snapshotData = data
                sem.signal()
            }
            if sem.wait(timeout: .now() + 2.0) == .success,
                let data = snapshotData,
                let snap = try? JSONCoding.decoder.decode(AgentRuntimeStateSnapshot.self, from: data),
                snap.forwarding
            {
                observedForwarding = true
                break
            }
        }

        XCTAssertTrue(
            observedForwarding,
            "real Rust detector + real MacDNSAgent must enter compatibility forwarding when DoH fails and DHCP DNS answers"
        )
        XCTAssertEqual(detector.getCurrentStatus(), .dnsIntercepted)
        XCTAssertGreaterThanOrEqual(
            dhcpRefreshCount.get(),
            3,
            "Rust must invoke the on-demand DHCP refresh callback on every compatibility probe"
        )
        XCTAssertGreaterThanOrEqual(
            udpDNS.receivedQueries,
            2,
            "loopback DHCP UDP DNS responder must receive probes for confirmation"
        )
        XCTAssertEqual(
            readyCount.get(),
            0,
            "CompatibilityRequired must not release NetworkReadySignal"
        )
    }

    func testInvalidationSerializesWithMainQueueEventDeliveryAndDropsStaleHealthyOutcome() throws {
        let detector = CaptiveFFITestDetector.shared
        defer {
            detector.delegate = nil
            detector.invalidateForNetworkTransition()
        }

        detector.invalidateForNetworkTransition()
        let oldEpoch = detector.currentDispatchEpoch()
        let oldProbeGen = CaptiveBindings.currentProbeGeneration()

        let delegate = RecordingCaptiveDetectorDelegate()
        detector.delegate = delegate

        // Network invalidation completes before the queued main-thread event runs.
        detector.invalidateForNetworkTransition()
        detector.handleRustEvent(
            eventKind: 1,
            oldCode: -1,
            newCode: 0,  // .healthy
            probeGen: oldProbeGen,
            lifecycleGen: 42,
            diagnostics: 0,
            capturedEpoch: oldEpoch
        )
        XCTAssertTrue(
            delegate.confirmedEvents.isEmpty,
            "Stale .healthy event queued before invalidation must be dropped"
        )

        // While a valid event is being accepted by the delegate, a concurrent
        // invalidation on another thread must wait until delegate delivery completes.
        let currentEpoch = detector.currentDispatchEpoch()
        let currentProbeGen = CaptiveBindings.currentProbeGeneration()
        let enteredDelegate = DispatchSemaphore(value: 0)
        let watcherReady = DispatchSemaphore(value: 0)
        let allowDelegateExit = DispatchSemaphore(value: 0)
        let invalidationCompleted = AtomicIntBox(0)

        delegate.onConfirmed = { _ in
            enteredDelegate.signal()
            watcherReady.signal()
            _ = allowDelegateExit.wait(timeout: .now() + 2.0)
        }

        let bgDone = expectation(description: "invalidation finishes after delegate returns")
        let watcherDone = expectation(description: "watcher observes invalidation blocked while delegate runs")
        DispatchQueue.global(qos: .userInitiated).async {
            _ = enteredDelegate.wait(timeout: .now() + 2.0)
            detector.invalidateForNetworkTransition()
            _ = invalidationCompleted.increment()
            bgDone.fulfill()
        }

        DispatchQueue.global(qos: .userInitiated).async {
            _ = watcherReady.wait(timeout: .now() + 2.0)
            Thread.sleep(forTimeInterval: 0.05)
            XCTAssertEqual(
                invalidationCompleted.get(),
                0,
                "invalidateForNetworkTransition must serialize with handleRustEvent delegate delivery"
            )
            allowDelegateExit.signal()
            watcherDone.fulfill()
        }

        detector.handleRustEvent(
            eventKind: 1,
            oldCode: -1,
            newCode: 0,
            probeGen: currentProbeGen,
            lifecycleGen: 43,
            diagnostics: 0,
            capturedEpoch: currentEpoch
        )

        wait(for: [bgDone, watcherDone], timeout: 3.0)
        XCTAssertEqual(delegate.confirmedEvents.count, 1)
        XCTAssertEqual(delegate.confirmedEvents.first?.newOutcome, .healthy)
    }
}
