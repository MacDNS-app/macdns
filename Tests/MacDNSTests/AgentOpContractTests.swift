// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared
import XCTest

/// Replays `Tests/Fixtures/agent-abi/agent-eval.json` through `AgentOp`, the
/// App's only path to `dns_agent_eval_json`: every vector's `meta` goes in as
/// the App builds it and its `data` must equal `baseline`.
final class AgentOpContractTests: XCTestCase {
    func testEveryVectorOfTheContractAnswersItsBaseline() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let vectors = try Self.loadVectors()
        XCTAssertFalse(vectors.isEmpty)
        for vector in vectors {
            let name = try XCTUnwrap(vector["name"] as? String)
            let meta = try XCTUnwrap(vector["meta"] as? [String: Any], name)
            let baseline = try XCTUnwrap(vector["baseline"] as? [String: Any], name)
            switch AgentOp.run(meta) {
            case .success(let data):
                XCTAssertEqual(data as NSDictionary, baseline as NSDictionary, name)
            case .failure(let error):
                XCTFail("\(name): \(error.localizedDescription)")
            }
        }
    }

    /// A malformed call is a broken contract, never a decision.
    func testAnUnknownOpIsAProtocolError() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        guard case .failure(.protocolError(let error)) = AgentOp.run(["op": "no_such_op"]) else {
            return XCTFail("an unknown op must answer a protocol error")
        }
        XCTAssertEqual(error.code, .unknownOp)
    }

    private static func loadVectors() throws -> [[String: Any]] {
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<3 {
            root.deleteLastPathComponent()
        }
        let url = root.appendingPathComponent("Tests/Fixtures/agent-abi/agent-eval.json")
        let object = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        return try XCTUnwrap(object["vectors"] as? [[String: Any]])
    }
}
