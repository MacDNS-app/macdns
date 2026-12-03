import Foundation

// The single owner of every user-visible protection string.
public enum ProtectionStatusPolicy {
    public static func headline(for status: ProtectionStatus) -> String {
        switch status.status {
        case .active:
            return "Protection Active"
        default:
            return "Protection Inactive"
        }
    }

    public static func statusMessage(for status: ProtectionStatus) -> String {
        switch status.status {
        case .active:
            return "Active"
        default:
            return "Protection Off"
        }
    }
}
