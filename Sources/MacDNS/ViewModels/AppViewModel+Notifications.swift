// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
@preconcurrency import UserNotifications

struct LicenseExpirationNotificationPlan {
    struct Notification: Equatable {
        let id: String
        let title: String
        let body: String
        let timeInterval: TimeInterval
    }

    let identifiersToRemove: [String]
    let notifications: [Notification]

    private static let thresholds: [(suffix: String, hoursBefore: Int, message: String)] = [
        ("24h", 24, "expires in 24 hours"),
        ("12h", 12, "expires in 12 hours"),
        ("2h", 2, "expires in 2 hours"),
        ("now", 0, "has expired"),
    ]

    static func make(
        for info: LicenseInfo?,
        now: Date = Date()
    ) -> LicenseExpirationNotificationPlan {
        let identifiersToRemove = ["trial", "license"].flatMap { prefix in
            thresholds.map { "\(prefix)-expiring-\($0.suffix)" }
        }
        guard let info, let expiresAt = info.expiresAt else {
            return LicenseExpirationNotificationPlan(
                identifiersToRemove: identifiersToRemove,
                notifications: []
            )
        }

        let isTrial = info.status == .trial
        let prefix = isTrial ? "trial" : "license"
        let typeLabel = isTrial ? "trial" : "license"
        let notifications = thresholds.compactMap { threshold -> Notification? in
            let fireDate = expiresAt.addingTimeInterval(
                -Double(threshold.hoursBefore) * 3600
            )
            let timeInterval = fireDate.timeIntervalSince(now)
            guard timeInterval > 1 else { return nil }

            let isExpired = threshold.hoursBefore == 0
            let title =
                isTrial
                ? (isExpired ? "Trial Expired" : "Trial Expiring Soon")
                : (isExpired ? "License Expired" : "License Expiring Soon")
            let actionMessage =
                isTrial
                ? "Get a license to continue using MacDNS."
                : "Renew your subscription to continue using MacDNS."
            let body =
                isExpired
                ? "Your \(typeLabel) has expired. \(actionMessage)"
                : "Your \(typeLabel) \(threshold.message). \(actionMessage)"
            return Notification(
                id: "\(prefix)-expiring-\(threshold.suffix)",
                title: title,
                body: body,
                timeInterval: timeInterval
            )
        }

        return LicenseExpirationNotificationPlan(
            identifiersToRemove: identifiersToRemove,
            notifications: notifications
        )
    }
}

/// User notifications: license expiration reminders, one-off notices and the
/// authorization request.
@MainActor
extension AppViewModel {
    // MARK: - Scheduled Notifications

    /// Schedules the license and trial expiration notifications. Runs whenever
    /// licenseInfo is updated.
    func scheduleExpirationNotifications() {
        let plan = LicenseExpirationNotificationPlan.make(for: licenseInfo)
        UNUserNotificationCenter.current().removePendingNotificationRequests(
            withIdentifiers: plan.identifiersToRemove
        )

        guard let expiresAt = licenseInfo?.expiresAt else { return }
        let typeLabel = licenseInfo?.status == .trial ? "trial" : "license"
        logger.info(
            "Scheduling \(typeLabel, privacy: .public) expiration notifications (expires: \(expiresAt.formatted(date: .abbreviated, time: .shortened), privacy: .public))"
        )

        for notification in plan.notifications {
            scheduleNotification(
                id: notification.id,
                title: notification.title,
                body: notification.body,
                timeInterval: notification.timeInterval
            )
        }
    }

    private func scheduleNotification(id: String, title: String, body: String, timeInterval: TimeInterval) {
        let center = UNUserNotificationCenter.current()

        center.getNotificationSettings { [weak self] settings in
            guard settings.authorizationStatus == .authorized else {
                self?.logger.warning("Notification permission not granted, cannot schedule \(id, privacy: .public)")
                return
            }

            let content = UNMutableNotificationContent()
            content.title = title
            content.body = body
            content.sound = .default
            content.interruptionLevel = .timeSensitive

            let trigger = UNTimeIntervalNotificationTrigger(timeInterval: timeInterval, repeats: false)
            let request = UNNotificationRequest(identifier: id, content: content, trigger: trigger)

            center.add(request) { error in
                if let error = error {
                    self?.logger.error(
                        "Failed to schedule '\(id, privacy: .public)': \(error.localizedDescription, privacy: .public)"
                    )
                } else {
                    let fireDate = Date().addingTimeInterval(timeInterval)
                    let hours = Int(timeInterval / 3600)
                    let minutes = Int((timeInterval.truncatingRemainder(dividingBy: 3600)) / 60)
                    let fireDateLabel = fireDate.formatted(date: .abbreviated, time: .shortened)
                    let scheduledMessage =
                        "Scheduled '\(id)' for \(fireDateLabel) (\(hours)h \(minutes)m)"
                    self?.logger.info("\(scheduledMessage, privacy: .public)")
                }
            }
        }
    }

    // MARK: - Immediate Notifications

    /// Sends an immediate notification with a 24-hour cooldown per ID.
    func sendNotificationOnce(id: String, title: String, body: String) {
        let key = "lastNotification_\(id)"
        let lastNotification = UserDefaults.standard.object(forKey: key) as? Date
        let cooldown: TimeInterval = 24 * 3600

        if let last = lastNotification, Date().timeIntervalSince(last) < cooldown {
            logger.debug("Notification \(id, privacy: .public) skipped - cooldown active")
            return
        }

        let center = UNUserNotificationCenter.current()
        center.getNotificationSettings { [weak self] settings in
            guard settings.authorizationStatus == .authorized else {
                self?.logger.warning("Notification permission not granted")
                return
            }

            let content = UNMutableNotificationContent()
            content.title = title
            content.body = body
            content.sound = .default
            content.interruptionLevel = .timeSensitive

            let request = UNNotificationRequest(
                identifier: id,
                content: content,
                trigger: nil  // Immediate
            )

            center.add(request) { error in
                if let error = error {
                    self?.logger.error(
                        "Failed to send notification: \(error.localizedDescription, privacy: .public)"
                    )
                } else {
                    self?.logger.info("Sent notification: \(id, privacy: .public)")
                    UserDefaults.standard.set(Date(), forKey: key)
                }
            }
        }
    }

    func requestNotificationPermission() {
        Task { await requestNotificationAuthorization() }
    }

    func requestNotificationAuthorization() async {
        do {
            let granted = try await UNUserNotificationCenter.current().requestAuthorization(
                options: [.alert, .sound])
            if granted {
                logger.info("Notification permission granted")
                // Reminders for a license that arrived before the grant were skipped.
                scheduleExpirationNotifications()
            } else {
                logger.warning("Notification permission denied")
            }
        } catch {
            logger.error(
                "Failed to request notification permission: \(error.localizedDescription, privacy: .public)"
            )
        }
    }
}
