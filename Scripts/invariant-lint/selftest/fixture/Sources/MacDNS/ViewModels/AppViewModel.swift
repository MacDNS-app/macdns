import Foundation

@MainActor
final class AppViewModel: ObservableObject {
    @Published var statusMessage = ""
    var protectionStatus = ProtectionStatus.evaluate(ProtectionStatusInput(provider: .unreadable))
    let healthQueue = DispatchQueue(label: "app.macdns.app.health")

    func refreshRuntimeState() {
        updateStatusMessage()
    }

    func updateStatusMessage() {
        statusMessage = ProtectionStatusPolicy.statusMessage(for: protectionStatus)
    }

    // ALLOWLIST SUBJECT for J07: a 24h notification cooldown timestamp. It is a
    // presentation timestamp, never read back as configuration.
    func sendNotificationOnce(_ key: String) {
        let last = UserDefaults.standard.double(forKey: key)
        guard Date().timeIntervalSince1970 - last > 86_400 else { return }
        UserDefaults.standard.set(Date().timeIntervalSince1970, forKey: key)
    }
}
