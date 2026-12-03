// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import XCTest

@testable import MacDNSAgent
@testable import Shared

/// Swift side of the `dns_agent_*` binding (`AgentBindings`): a handle is
/// created and destroyed in the real debug dylib, an ok envelope decodes as
/// its data, an error envelope decodes as a failure carrying its code and never
/// as a verdict, and a dylib that cannot load is a failure.
final class AgentBindingsContractTests: XCTestCase {
    private let unloadable = CoreDylib(pathProvider: {
        .failure(.libraryNotFound(path: "/nonexistent", message: "no dylib in this test"))
    })

    override func setUpWithError() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
    }

    func testAHandleIsCreatedAndDestroyedInTheDebugDylib() throws {
        let handle = try makeEngineHandle()

        XCTAssertNotEqual(handle, 0)
        XCTAssertTrue(AgentBindings.destroy(handle: handle))
        XCTAssertFalse(AgentBindings.destroy(handle: handle), "a destroyed handle is unknown")
        XCTAssertEqual(AgentBindings.create(config: Data("not JSON".utf8)), 0)
    }

    func testAnOkEnvelopeDecodesAsItsData() throws {
        let handle = try makeEngineHandle()
        defer { AgentBindings.destroy(handle: handle) }

        guard case .success(.ok(let data)) = command(handle, ["op": "update_get_cached"]) else {
            return XCTFail("update_get_cached must answer an ok envelope")
        }
        let object = try XCTUnwrap(data as? [String: Any])
        XCTAssertEqual(object["found"] as? Bool, false)
        XCTAssertEqual(
            AgentBindings.commandObject(handle: handle, cmd: ["op": "update_get_cached"])?["found"] as? Bool,
            false
        )
        XCTAssertNotNil(AgentBindings.commandRawDataObject(handle: handle, cmd: ["op": "engine_read_full_config"]))
    }

    func testAnErrorEnvelopeIsAFailureWithItsCodeNeverAVerdict() throws {
        let handle = try makeEngineHandle()
        let engineless = AgentBindings.create(config: Data("{}".utf8))
        let unknownHandle = handle &+ 1_000_000
        defer {
            AgentBindings.destroy(handle: handle)
            AgentBindings.destroy(handle: engineless)
        }
        XCTAssertNotEqual(engineless, 0)

        for (label, target, op, code) in [
            ("unknown op", handle, "engine_license_status_changed", "unknown_op"),
            ("unknown handle", unknownHandle, "update_get_cached", "invalid_argument"),
            ("handle without an engine", engineless, "update_get_cached", "invalid_argument"),
        ] {
            guard case .success(.protocolError(let answered, let message)) = command(target, ["op": op]) else {
                XCTFail("\(label): an error envelope must decode as a protocol error")
                continue
            }
            XCTAssertEqual(answered, code, label)
            XCTAssertFalse(message.isEmpty, label)
            XCTAssertNil(AgentBindings.commandObject(handle: target, cmd: ["op": op]), label)
            XCTAssertNil(AgentBindings.commandRawDataObject(handle: target, cmd: ["op": op]), label)
        }
    }

    /// The network and proxy-control commands the shell sends answer in the
    /// shape it reads, and the commands they replaced are gone.
    func testTheShellsNetworkAndProxyControlCommandsAnswerInTheShapeItReads() throws {
        let handle = try makeEngineHandle()
        defer { AgentBindings.destroy(handle: handle) }

        let keys = AgentBindings.commandObject(
            handle: handle,
            cmd: ["op": "engine_network_keys_changed", "changed_keys": ["State:/Network/Global/IPv4"], "callback_lifecycle_generation": 0]
        )
        XCTAssertEqual(keys?["ok"] as? Bool, true)

        let begun = AgentBindings.commandObject(handle: handle, cmd: ["op": "engine_proxy_control_begin", "retry_generation": NSNull()])
        let generation = try XCTUnwrap((begun?["generation"] as? NSNumber)?.uint64Value)
        XCTAssertNotEqual(generation, 0)
        XCTAssertNil(
            AgentBindings.commandObject(handle: handle, cmd: ["op": "engine_proxy_control_begin", "retry_generation": generation + 1])?["generation"]
                as? NSNumber,
            "a retry that no longer owns the link claims nothing"
        )
        XCTAssertEqual(
            AgentBindings.commandObject(handle: handle, cmd: ["op": "engine_proxy_control_is_current", "generation": generation])?["current"] as? Bool,
            true
        )
        XCTAssertNotNil(AgentBindings.commandObject(handle: handle, cmd: ["op": "engine_proxy_control_session_installed"]))

        let dropped = try XCTUnwrap(
            AgentBindings.commandObject(
                handle: handle,
                cmd: ["op": "engine_proxy_control_dropped", "generation": generation, "had_connection": true]
            )
        )
        XCTAssertEqual(dropped["action"] as? String, "stop", "a stopped resolver keeps no link")
        XCTAssertTrue(dropped["retry_generation"] is NSNull)
        XCTAssertTrue(dropped["retry_delay_ms"] is NSNull)
        XCTAssertEqual(
            AgentBindings.commandObject(handle: handle, cmd: ["op": "engine_proxy_control_is_current", "generation": generation])?["current"] as? Bool,
            false
        )

        for op in ["engine_network_status_changed", "engine_network_config_changed"] {
            guard case .success(.protocolError(let code, _)) = command(handle, ["op": op]) else {
                XCTFail("\(op) must be an error envelope")
                continue
            }
            XCTAssertEqual(code, "unknown_op", op)
        }
    }

    func testAnEnvelopeOutsideTheContractIsMalformed() {
        for (label, text) in [
            ("ok is not a boolean", #"{"ok":1,"data":{}}"#),
            ("ok without data", #"{"ok":true,"error":{}}"#),
            ("error without a code", #"{"ok":false,"error":{"message":"m"}}"#),
            ("unknown code", #"{"ok":false,"error":{"code":"later","message":"m"}}"#),
            ("extra key", #"{"ok":true,"data":{},"more":1}"#),
            ("not an object", "[]"),
        ] {
            guard case .failure(.malformedEnvelope) = CoreEvalEnvelope.decode(Data(text.utf8)) else {
                XCTFail("\(label): must not decode as an answer")
                continue
            }
        }
    }

    func testADylibThatCannotLoadIsAFailure() throws {
        let cmd = try JSONSerialization.data(withJSONObject: ["op": "update_get_cached"])

        XCTAssertEqual(AgentBindings.create(config: Data("{}".utf8), dylib: unloadable), 0)
        XCTAssertFalse(AgentBindings.destroy(handle: 1, dylib: unloadable))
        guard case .failure(.dylibUnavailable) = AgentBindings.command(handle: 1, cmd: cmd, dylib: unloadable) else {
            return XCTFail("a dylib that cannot load must be a failure")
        }
        XCTAssertNil(AgentBindings.commandObject(handle: 1, cmd: ["op": "update_get_cached"], dylib: unloadable))
    }

    // MARK: - Helpers

    private func makeEngineHandle() throws -> UInt64 {
        let root = try makeHermeticTempDir()
        let config: [String: Any] = [
            "state_file": root.appendingPathComponent("state.json").path,
            "blocklists_dir": root.appendingPathComponent("blocklists").path,
        ]
        return AgentBindings.create(config: try JSONSerialization.data(withJSONObject: config))
    }

    private func command(_ handle: UInt64, _ cmd: [String: Any]) -> Result<CoreEvalEnvelope, ConfigBindingsError> {
        guard let data = try? JSONSerialization.data(withJSONObject: cmd) else {
            return .failure(.noAnswer)
        }
        return AgentBindings.command(handle: handle, cmd: data)
    }
}
