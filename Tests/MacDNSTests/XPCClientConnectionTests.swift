// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared
import XCTest

@testable import MacDNS

/// Which connection the App keeps when XPC reports one interrupted or
/// invalidated. No message is sent, so the Agent requirement is never checked.
final class XPCClientConnectionTests: XCTestCase {
    private var listener: NSXPCListener!
    private var client: XPCClient!

    override func setUp() {
        super.setUp()
        let listener = NSXPCListener.anonymous()
        listener.resume()
        self.listener = listener
        client = XPCClient(
            makeConnection: { NSXPCConnection(listenerEndpoint: listener.endpoint) },
            bundledAgentHash: { "bundled" }
        )
    }

    override func tearDown() {
        client.resetConnection()
        listener.invalidate()
        super.tearDown()
    }

    /// An interrupted connection reaches the relaunched Agent on its next
    /// message. Dropping it without invalidating it would leak it.
    func testInterruptedConnectionIsKept() throws {
        let first = client.getConnection()

        try XCTUnwrap(first.interruptionHandler)()

        XCTAssertTrue(client.getConnection() === first)
    }

    /// A license call the App gives up on while the Agent still works reports a
    /// failure the Agent never had, and turns protection off.
    func testLicenseCallsOutwaitTheLongestLicenseOperation() {
        XCTAssertGreaterThan(XPCClient.licenseReplyTimeout, LicenseRequestBudget.operation)
    }

    /// Swift's `LicenseRequestBudget` drives `XPCClient.licenseReplyTimeout`,
    /// while Rust's `macdns_license::budget` bounds actual Keygen request
    /// chains. Pin all four constants across the ABI so they cannot diverge.
    func testSwiftLicenseRequestBudgetMatchesRustCoreConstants() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let result = LicenseOp.run(["op": "request_budget_constants"])
        guard case .success(let data) = result else {
            return XCTFail("request_budget_constants failed: \(result)")
        }
        let perRequest = try XCTUnwrap((data["per_request_secs"] as? NSNumber)?.doubleValue)
        let maxRequests = try XCTUnwrap((data["max_requests_per_operation"] as? NSNumber)?.intValue)
        let localWork = try XCTUnwrap((data["local_work_secs"] as? NSNumber)?.doubleValue)
        let operation = try XCTUnwrap((data["operation_secs"] as? NSNumber)?.doubleValue)

        XCTAssertEqual(LicenseRequestBudget.perRequest, perRequest, accuracy: 0.0001)
        XCTAssertEqual(LicenseRequestBudget.maxRequestsPerOperation, maxRequests)
        XCTAssertEqual(LicenseRequestBudget.localWork, localWork, accuracy: 0.0001)
        XCTAssertEqual(LicenseRequestBudget.operation, operation, accuracy: 0.0001)
        XCTAssertGreaterThan(XPCClient.licenseReplyTimeout, operation)
    }

    func testInvalidatedConnectionIsReplaced() throws {
        let first = client.getConnection()

        try XCTUnwrap(first.invalidationHandler)()

        XCTAssertFalse(client.getConnection() === first)
    }

    // MARK: - Full-config save method

    /// An older Agent may not export `saveFullConfigData`, and NSXPC gives no
    /// reliable error for it, so the App uses it only once the running Agent's
    /// hash proved it is the bundled build.
    func testFullConfigIsSentAsDataOnlyToAnAgentProvenToBeTheBundledBuild() {
        let connection = client.getConnection()
        XCTAssertEqual(client.fullConfigSaveMethod, .dictionary, "unknown Agent")

        client.recordAgentBinaryHash("bundled", on: connection)
        XCTAssertEqual(client.fullConfigSaveMethod, .data)
    }

    func testAMismatchedOrMissingHashKeepsTheDictionaryMethod() {
        let connection = client.getConnection()

        client.recordAgentBinaryHash("older", on: connection)
        XCTAssertEqual(client.fullConfigSaveMethod, .dictionary)

        client.recordAgentBinaryHash("bundled", on: connection)
        client.recordAgentBinaryHash(nil, on: connection)
        XCTAssertEqual(client.fullConfigSaveMethod, .dictionary)
    }

    /// An unreadable bundled Agent proves nothing.
    func testAnUnreadableBundledAgentNeverProvesAMatch() {
        let unreadable = XPCClient(
            makeConnection: { NSXPCConnection(listenerEndpoint: self.listener.endpoint) },
            bundledAgentHash: { nil }
        )
        defer { unreadable.resetConnection() }

        unreadable.recordAgentBinaryHash("running", on: unreadable.getConnection())
        XCTAssertEqual(unreadable.fullConfigSaveMethod, .dictionary)
    }

    /// A relaunched or replaced Agent must prove itself again.
    func testTheProofEndsWithTheConnectionItWasMadeOn() throws {
        let first = client.getConnection()
        client.recordAgentBinaryHash("bundled", on: first)

        try XCTUnwrap(first.interruptionHandler)()
        XCTAssertEqual(client.fullConfigSaveMethod, .dictionary, "interrupted: the Agent may have changed")

        client.recordAgentBinaryHash("bundled", on: client.getConnection())
        client.resetConnection()
        XCTAssertEqual(client.fullConfigSaveMethod, .dictionary, "reset: a new Agent")

        client.recordAgentBinaryHash("bundled", on: first)
        XCTAssertEqual(client.fullConfigSaveMethod, .dictionary, "a late answer from a replaced connection")
    }

    /// The invalidation of a connection that was reset arrives later, on an
    /// XPC thread. By then the App may already hold the next connection.
    func testInvalidationOfAReplacedConnectionKeepsItsSuccessor() throws {
        let first = client.getConnection()
        let lateInvalidation = try XCTUnwrap(first.invalidationHandler)
        client.resetConnection()
        let second = client.getConnection()
        XCTAssertFalse(second === first)

        lateInvalidation()

        XCTAssertTrue(client.getConnection() === second)
    }
}
