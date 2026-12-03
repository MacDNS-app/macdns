import Foundation

public struct ProtectionStatusInput {
    public struct ProviderReport {
        public let interceptionState: String?
        public static let unreadable = ProviderReport(interceptionState: nil)
    }

    public let provider: ProviderReport
}

// The core decides; the App passes the snapshot as reported.
public struct ProtectionStatus {
    public enum Status: String {
        case active
        case degradedForwarding = "degraded_forwarding"
        case providerUnknown = "provider_unknown"
    }

    public let status: Status

    public static func evaluate(_ input: ProtectionStatusInput) -> ProtectionStatus {
        let meta: [String: Any] = [
            "op": "protection_status",
            "proxy_interception_state": input.provider.interceptionState ?? NSNull(),
        ]
        _ = meta
        return ProtectionStatus(status: .providerUnknown)
    }
}
