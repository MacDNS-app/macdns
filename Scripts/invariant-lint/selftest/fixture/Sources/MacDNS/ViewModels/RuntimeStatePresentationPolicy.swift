import Foundation

// Passes the agent's report to the core as is, and no interception state when
// the snapshot could not be read.
struct RuntimeStatePresentationPolicy {
    static func presentation(for snapshot: RuntimeStateSnapshot) -> ProtectionStatusInput.ProviderReport {
        ProtectionStatusInput.ProviderReport(interceptionState: snapshot.proxyInterceptionState)
    }

    static var unavailable: ProtectionStatusInput {
        ProtectionStatusInput(provider: .unreadable)
    }
}
