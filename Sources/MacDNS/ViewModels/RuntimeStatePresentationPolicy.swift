// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared

/// What the App shows of the provider after reading, or failing to read, the
/// Agent's runtime snapshot.
struct RuntimeStatePresentation: Equatable {
    /// Passed to the core as is. The core decides what it means.
    let provider: ProtectionStatusInput.ProviderReport
    /// Text the Resolver row shows instead of the one the status gives,
    /// because the App knows something the snapshot does not.
    let resolverModeOverride: String?
}

/// Interception state reaches the App only inside the Agent's snapshot, so a
/// snapshot that cannot be read leaves the provider unknown. That failure
/// invalidates only the provider view: it never implies the resolver stopped,
/// which the caller keeps modelling separately through `servicesRunning`.
enum RuntimeStatePresentationPolicy {
    static func presentation(for runtimeState: AgentRuntimeState) -> RuntimeStatePresentation {
        RuntimeStatePresentation(
            provider: ProtectionStatusInput.ProviderReport(
                interceptionState: runtimeState.proxyInterceptionState,
                interceptionReason: runtimeState.proxyInterceptionReason,
                forwarding: runtimeState.forwarding
            ),
            resolverModeOverride: nil
        )
    }

    /// The runtime snapshot could not be read.
    static var unavailable: RuntimeStatePresentation {
        RuntimeStatePresentation(provider: .unreadable, resolverModeOverride: nil)
    }

    /// The Agent stayed in a lifecycle transition for the whole retry budget.
    static var transitioning: RuntimeStatePresentation {
        RuntimeStatePresentation(provider: .unreadable, resolverModeOverride: "Starting or stopping")
    }

    /// The App turned the DNS Proxy off for a captive-portal sign-in.
    static var captiveBypass: RuntimeStatePresentation {
        RuntimeStatePresentation(
            provider: .unreadable, resolverModeOverride: ProtectionStatusPolicy.captiveBypassMessage)
    }
}
