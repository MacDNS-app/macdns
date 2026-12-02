// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

@main
class AgentMain: NSObject, NSXPCListenerDelegate {
    // Held statically so the sources are never deallocated.
    private static var sigTermSource: DispatchSourceSignal?
    private static var sigIntSource: DispatchSourceSignal?
    /// Dedicated queue for SIGTERM/SIGINT delivery so termination never waits
    /// behind a blocked main queue (for example, `flock` in a refresh callback).
    internal static let terminationQueue = DispatchQueue(
        label: "app.macdns.agent.termination",
        qos: .userInitiated
    )

    /// Installs the production SIGTERM and SIGINT dispatch sources. Extracted
    /// so acceptance tests exercise the exact termination handler path without
    /// duplicating signal plumbing. `agent` is resolved only inside a handler,
    /// so installing the sources never constructs `MacDNSAgent.shared` (which
    /// bootstraps `state.json` and can block on its lock) ahead of the XPC
    /// listener.
    internal static func installTerminationSignalSources(
        for agent: @escaping @autoclosure () -> MacDNSAgent = MacDNSAgent.shared,
        terminationBudget: TimeInterval = 15,
        queue: DispatchQueue = terminationQueue,
        onExit: @escaping (Int32) -> Void = { exit($0) }
    ) -> (sigTerm: DispatchSourceSignal, sigInt: DispatchSourceSignal) {
        signal(SIGTERM, SIG_IGN)
        signal(SIGINT, SIG_IGN)

        // launchd sends SIGTERM on unregister.
        let sigTerm = DispatchSource.makeSignalSource(signal: SIGTERM, queue: queue)
        sigTerm.setEventHandler {
            AgentLogger.shared.info("Received SIGTERM, shutting down...")
            let drained = MacDNSAgent.shutdownServices(
                of: agent,
                terminationBudget: terminationBudget
            )
            onExit(drained ? EXIT_SUCCESS : EXIT_FAILURE)
        }
        sigTerm.resume()

        let sigInt = DispatchSource.makeSignalSource(signal: SIGINT, queue: queue)
        sigInt.setEventHandler {
            AgentLogger.shared.info("Received SIGINT, shutting down...")
            let drained = MacDNSAgent.shutdownServices(
                of: agent,
                terminationBudget: terminationBudget
            )
            onExit(drained ? EXIT_SUCCESS : EXIT_FAILURE)
        }
        sigInt.resume()

        return (sigTerm: sigTerm, sigInt: sigInt)
    }

    /// Unlike signal() handlers, DispatchSource handlers can call async code,
    /// take locks and allocate without risking deadlock.
    private static func setupSignalHandlers() {
        let sources = installTerminationSignalSources()
        sigTermSource = sources.sigTerm
        sigIntSource = sources.sigInt
    }

    static func main() {
        // Seed RUST_BACKTRACE before the resolver dylib loads so the Rust
        // panic hook's Backtrace::force_capture() yields a populated frame
        // list. overwrite=0 preserves an operator-provided value.
        setenv("RUST_BACKTRACE", "full", 0)

        let delegate = AgentMain()

        setupSignalHandlers()

        let descriptorLimit = AgentFileDescriptorLimit.raise()
        if descriptorLimit < AgentFileDescriptorLimit.target {
            AgentLogger.shared.warning(
                "File descriptor limit is \(descriptorLimit), below the \(AgentFileDescriptorLimit.target) the resolver is sized for"
            )
        }

        // Register the XPC listener before any long-running work so launchd
        // does not treat the agent as unresponsive.
        let listener = NSXPCListener(machServiceName: "app.macdns.agent")
        listener.delegate = delegate
        listener.resume()
        AgentLogger.shared.info("MacDNSAgent XPC listener registered")

        // The resolver builds its configuration from state.json at start().
        // Only the allowlist, which lives in LMDB, is synced here.
        let allowlistSyncStartedAt = ProcessInfo.processInfo.systemUptime
        MacDNSAgent.shared.syncAllowlistToLMDB()
        let allowlistSyncElapsed =
            ProcessInfo.processInfo.systemUptime - allowlistSyncStartedAt
        AgentLogger.shared.info(
            String(
                format: "Allowlist startup sync completed in %.1fs",
                allowlistSyncElapsed
            )
        )

        // initializeLicense() loads license state from disk and must finish before
        // restoreServicesIfEnabled() reads it.
        Task {
            await MacDNSAgent.shared.initializeLicense()

            await MacDNSAgent.shared.restoreServicesIfEnabled()
            AgentLogger.shared.info("MacDNSAgent fully initialized")
        }

        RunLoop.main.run()
    }

    func listener(
        _ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection
    ) -> Bool {
        guard CodeSignValidator.validateConnection(newConnection) else {
            let info = CodeSignValidator.getCodeSigningInfo(newConnection)
            AgentLogger.shared.error("Rejecting XPC connection from unauthorized process: \(info)")
            return false
        }

        let exportedInterface = NSXPCInterface(with: MacDNSXPCProtocol.self)
        FullConfigPayloadPolicy.restrictPayloadClasses(on: exportedInterface)
        newConnection.exportedInterface = exportedInterface
        newConnection.exportedObject = MacDNSAgent.shared
        newConnection.resume()
        return true
    }
}
