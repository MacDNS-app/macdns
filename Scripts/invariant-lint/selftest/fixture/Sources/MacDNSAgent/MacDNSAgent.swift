import Foundation
import Shared

// Swift shell of the agent. Service lifecycle, proxy readiness, policy replay
// and saveFullConfig transactions live in Rust (`macdns-agent`); Swift still
// guards its remaining captive-resolver transition flag with a function-scoped
// `defer`.
class MacDNSAgent: NSObject {
    static let shared = MacDNSAgent()

    private let lifecycleLock = NSLock()
    private var isPreparingCaptiveResolver = false
    // NEGATIVE CONTROL for J17: a mode flag, not a transition guard. Its name
    // is outside the `is<Verb>ing…` shape the rule scopes itself to.
    private var isInForwardingMode = false

    private func ensureResolverRunningForCaptiveForwarding() -> Bool {
        let acquired = lifecycleLock.withLock { () -> Bool in
            guard !isPreparingCaptiveResolver else { return false }
            isPreparingCaptiveResolver = true
            return true
        }
        guard acquired else { return false }

        defer {
            finishLifecycleTransition { isPreparingCaptiveResolver = false }
        }

        return true
    }

    private func finishLifecycleTransition(_ updateFlag: () -> Void) {
        lifecycleLock.withLock { updateFlag() }
    }

    // NEGATIVE CONTROL for J17: `isInForwardingMode` is a mode flag whose
    // lifetime outlives this function, so the rule's flag shape excludes it.
    private func enterForwardingFailSafe() {
        lifecycleLock.withLock {
            isInForwardingMode = true
        }
    }

    private func handleHostRequest(_ op: String, kind: String) {
        switch op {
        case "post_darwin_notification":
            switch kind {
            case "proxy_enable":
                notifyProxyEnable()
            case "proxy_disable":
                notifyProxyDisable()
            case "bypass_enable":
                notifyBypassEnable()
            case "bypass_disable":
                notifyBypassDisable()
            default:
                break
            }
        default:
            break
        }
    }

    private func makeEngineConfig() -> [String: Any] {
        [
            "network_ready_initially_open": false,
        ]
    }

    private func installNetworkReadyBridge() {
        let gate = environment.networkReadyGate
        networkReadyBridgeTask = Task {
            await gate.run {
                _ = AgentBindings.commandObject(
                    handle: engineHandle,
                    cmd: ["op": "engine_network_ready_mark", "reason": "host_gate_opened"]
                )
            }
        }
    }
}
