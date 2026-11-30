// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

@testable import MacDNSAgent

/// What a sessionless fake reports for a forced refresh.
enum SessionlessBlocklistUpdateResult: Equatable {
    case changed
    case unchanged
    case loadedStale
    case failed
}

/// A `BlocklistResolverBackend` fake without resolver sessions. It answers
/// the three blocklist calls without a session and serves one fixed session
/// while it runs, so its lifecycle state and generation stay the consistent
/// pair `BlocklistManager.admittedSession()` requires.
protocol SessionlessBlocklistBackend: BlocklistResolverBackend {
    /// `settingsPath` is the `state.json` the category selection is read from.
    func configureBlocklist(settingsPath: String) -> Bool
    func forceBlocklistUpdateResult() -> SessionlessBlocklistUpdateResult
    func reloadBlocklist() -> Bool
}

extension SessionlessBlocklistBackend {
    func isRunning() -> Bool { true }
    func lifecycleState() -> ResolverLifecycleState {
        isRunning() ? .serving : .stopped
    }
    func currentSessionGeneration() -> UInt64 { isRunning() ? 1 : 0 }

    func configureBlocklist(
        stateFile: String,
        blocklistsDir _: String?,
        expectedSession _: UInt64
    ) -> ResolverModule.SessionBlocklistApplyResult {
        configureBlocklist(settingsPath: stateFile) ? .applied : .failed
    }

    func reloadBlocklist(
        stateFile _: String?,
        blocklistsDir _: String?,
        expectedSession _: UInt64
    ) -> ResolverModule.SessionBlocklistApplyResult {
        reloadBlocklist() ? .applied : .failed
    }

    func forceBlocklistUpdateResult(
        expectedSession _: UInt64
    ) -> ResolverModule.SessionBlocklistUpdateResult {
        switch forceBlocklistUpdateResult() {
        case .changed: return .changed
        case .unchanged: return .unchanged
        case .loadedStale: return .loadedStale
        case .failed: return .failed
        }
    }

    func coreAdmissionSession(_: UInt64) -> UInt64? { nil }
}
