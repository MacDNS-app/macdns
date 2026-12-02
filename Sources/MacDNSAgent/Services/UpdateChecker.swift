// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

// MARK: - Update Checker

/// Checks appcast.xml and signals the App when an update is available.
///
/// HTTP fetching, appcast XML parsing, and numeric version comparison are
/// executed in Rust (`macdns_agent::update_checker`) through `AgentBindings`.
actor UpdateChecker {

    // MARK: - Singleton

    static let shared = UpdateChecker()

    // MARK: - Configuration

    /// Must stay identical to `SPARKLE_FEED_URL` in `helper.mk`. The agent's
    /// update notification and the App's Sparkle updater must never read
    /// different feeds.
    static let appcastFeedURL = "https://raw.githubusercontent.com/MacDNS-app/macdns/main/appcast.xml"

    /// Each scheduled check gets bounded retries before the next 2h cycle.
    static let initialRetryDelays: [TimeInterval] = [15, 60, 300]

    static let checkInterval: TimeInterval = 2 * 3600

    // MARK: - Properties

    private let currentVersionProvider: @Sendable () -> String
    private let handleBox: AgentHandleBox

    nonisolated(unsafe) var onUpdateAvailable: (() -> Void)?

    // MARK: - Initialization

    init(
        feedURL: String = UpdateChecker.appcastFeedURL,
        currentVersionProvider: @escaping @Sendable () -> String = {
            Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.0.0"
        }
    ) {
        self.currentVersionProvider = currentVersionProvider
        self.handleBox = AgentHandleBox {
            try? JSONSerialization.data(withJSONObject: [
                "feed_url": feedURL,
                "current_version": currentVersionProvider(),
            ])
        }
    }

    // MARK: - Public Methods

    /// Wakes the App through `onUpdateAvailable` when an update is available.
    /// - Returns: nil when the check failed.
    func checkForUpdates() async -> UpdateInfo? {
        let handle = handleBox.ensureHandle()
        guard handle != 0 else {
            AgentLogger.shared.error("Failed to check for updates: agent core unavailable")
            return nil
        }
        let currentVersion = currentVersionProvider()
        guard
            let cmd = try? JSONSerialization.data(withJSONObject: [
                "op": "update_check_once",
                "current_version": currentVersion,
            ])
        else {
            return nil
        }

        let result: Result<AgentEnvelope, ConfigBindingsError> = await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .utility).async {
                continuation.resume(returning: AgentBindings.command(handle: handle, cmd: cmd))
            }
        }

        guard case .success(.ok(let data)) = result,
            let info = AgentBindings.decodeUpdateInfo(from: data)
        else {
            return nil
        }

        if info.isUpdateAvailable {
            await MainActor.run {
                onUpdateAvailable?()
            }
        }

        return info
    }

    /// Runs for the Agent lifetime, independent of license and resolver state.
    static func runScheduledChecks(
        interval: TimeInterval = checkInterval,
        networkReadyGate: NetworkReadyWorkGate = .shared,
        check: (@Sendable () async -> Void)? = nil
    ) async {
        await networkReadyGate.run {
            while !Task.isCancelled {
                if let check {
                    await check()
                } else {
                    _ = await UpdateChecker.shared.checkForUpdatesWithBoundedRetry()
                }
                do {
                    try await Task.sleep(for: .seconds(max(interval, 0)))
                } catch {
                    return
                }
            }
        }
    }

    func checkForUpdatesWithBoundedRetry() async -> UpdateInfo? {
        await UpdateChecker.withBoundedRetry(retryDelays: UpdateChecker.initialRetryDelays) {
            await self.checkForUpdates()
        }
    }

    /// Retry sequencer, kept separate from the network call so the bounds and the
    /// cancellation behaviour are testable without network access. Returns the
    /// first successful result, or `nil` once the schedule is exhausted or the
    /// surrounding task is cancelled.
    static func withBoundedRetry(
        retryDelays: [TimeInterval],
        check: () async -> UpdateInfo?
    ) async -> UpdateInfo? {
        var attempt = 0
        while true {
            guard !Task.isCancelled else { return nil }
            if let info = await check() {
                return info
            }
            attempt += 1
            guard attempt <= retryDelays.count else {
                AgentLogger.shared.warning("Update check gave up after \(attempt) attempts")
                return nil
            }
            let delay = max(retryDelays[attempt - 1], 0)
            do {
                try await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
            } catch {
                return nil
            }
        }
    }

    func getCachedUpdateInfo() -> UpdateInfo? {
        let handle = handleBox.currentHandle
        guard handle != 0 else { return nil }
        let cmd = Data(#"{"op":"update_get_cached"}"#.utf8)
        guard case .success(.ok(let data)) = AgentBindings.command(handle: handle, cmd: cmd) else {
            return nil
        }
        return AgentBindings.decodeUpdateInfo(from: data)
    }

    // MARK: - Appcast Parsing

    /// Delegates to Rust `appcast_parse_version`, which matches
    /// `<sparkle:shortVersionString>([^<]+)</sparkle:shortVersionString>`
    /// (the display version) before `<sparkle:version>([^<]+)</sparkle:version>`
    /// (the build number).
    static func parseAppcastVersion(from data: Data) -> String? {
        guard
            let result = AgentBindings.evalObject([
                "op": "appcast_parse_version",
                "xml_b64": data.base64EncodedString(),
            ])
        else {
            return nil
        }
        return result["version"] as? String
    }
}
