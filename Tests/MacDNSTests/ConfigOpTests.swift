// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared
import XCTest

/// `ConfigOp` is the path every Settings facade takes to the core, so a core
/// it cannot reach and a request the core refuses must both come back as
/// failures, never as a verdict.
final class ConfigOpTests: XCTestCase {
    func testUnreachableDylibIsAFailureNotAVerdict() {
        let missing = CoreDylibError.libraryNotFound(path: "/nonexistent", message: "no dylib in this test")
        let dylib = CoreDylib(pathProvider: { .failure(missing) })
        let result = ConfigOp.run(["op": "ui_reserved_tlds"], dylib: dylib)
        XCTAssertEqual(result.failure, .core(.dylibUnavailable(missing)))
    }

    func testRefusedRequestIsAProtocolFailure() {
        guard case .protocolError(let error) = ConfigOp.run(["op": "ui_reserved_tlds", "extra": 1]).failure else {
            return XCTFail("an extra meta field must be refused")
        }
        XCTAssertEqual(error.code, .invalidArgument)
        XCTAssertEqual(error.part, .meta)
    }

    func testPolicyMetadataMatchesTheSwiftCases() throws {
        let metadata = try PolicyMetadata.load().get()
        XCTAssertEqual(Set(metadata.dohDispatchModes), Set(DoHDispatchMode.allCases))
        XCTAssertEqual(metadata.dohDispatchModes.map(\.ffiValue), [0, 1, 2])
        XCTAssertTrue(metadata.historyRetentionDayChoices.contains(metadata.historyDefault.retentionDays))
    }
}

private extension Result {
    var failure: Failure? {
        if case .failure(let error) = self { return error }
        return nil
    }
}
