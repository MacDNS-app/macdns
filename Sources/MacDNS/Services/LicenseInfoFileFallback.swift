// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

struct LicenseInfoFileFallbackOutcome {
    let info: LicenseInfo?
    let failureDescription: String?
}

enum LicenseInfoLoadFailurePolicy {
    static func resolve(
        lastAuthoritativeInfo: LicenseInfo?,
        canUseFileFallback: Bool,
        dylib: CoreDylib = .shared,
        loadFileFallback: () -> LicenseInfo?
    ) -> LicenseInfo? {
        resolveRefresh(
            refreshed: nil,
            lastAuthoritativeInfo: lastAuthoritativeInfo,
            canUseFileFallback: canUseFileFallback,
            dylib: dylib,
            loadFileFallback: loadFileFallback
        )
    }

    /// A refresh that returns no info is a failure, never permission: the UI
    /// must not fall back to "service allowed" because it could not read
    /// authoritative license state.
    static func resolveRefresh(
        refreshed: LicenseInfo?,
        lastAuthoritativeInfo: LicenseInfo?,
        canUseFileFallback: Bool,
        dylib: CoreDylib = .shared,
        loadFileFallback: () -> LicenseInfo?
    ) -> LicenseInfo? {
        switch LicenseDecisions.loadFailureResolution(
            hasRefreshed: refreshed != nil,
            hasLastAuthoritative: lastAuthoritativeInfo != nil,
            canUseFileFallback: canUseFileFallback,
            dylib: dylib
        ) {
        case .useRefreshed:
            return refreshed
        case .readFileFallback:
            return loadFileFallback()
        case .keepLastAuthoritative:
            return lastAuthoritativeInfo
        case .failClosed:
            return failClosedInfo()
        }
    }

    static func failClosedInfo() -> LicenseInfo {
        .unavailable
    }
}

struct LicenseInfoFileFallback {
    let path: URL
    let dylib: CoreDylib

    init(path: URL, dylib: CoreDylib = .shared) {
        self.path = path
        self.dylib = dylib
    }

    func load() -> LicenseInfoFileFallbackOutcome {
        let op = "app_fallback_load_path"
        let data: [String: Any]
        switch LicenseOp.run(["op": op, "path": path.path], dylib: dylib) {
        case .success(let answer):
            data = answer
        case .failure(let error):
            return blockedOutcome(reason: error.localizedDescription)
        }

        guard
            case .success(let hasInfo) = LicenseOp.boolean(data, "has_info", op: op),
            case .success(let infoJSONBase64) = LicenseOp.nullableString(data, "info_json_b64", op: op),
            case .success(let failureDescription) = LicenseOp.nullableString(data, "failure_description", op: op)
        else {
            return blockedOutcome(reason: ConfigOpError.malformedExchange(op: op).localizedDescription)
        }

        if !hasInfo {
            guard infoJSONBase64 == nil else {
                return blockedOutcome(reason: ConfigOpError.malformedExchange(op: op).localizedDescription)
            }
            if let failureDescription {
                return blockedOutcome(reason: failureDescription)
            }
            return LicenseInfoFileFallbackOutcome(info: nil, failureDescription: nil)
        }

        guard
            let infoJSONBase64,
            let infoData = Data(base64Encoded: infoJSONBase64)
        else {
            return blockedOutcome(reason: ConfigOpError.malformedExchange(op: op).localizedDescription)
        }

        do {
            let info = try JSONCoding.decoder.decode(LicenseInfo.self, from: infoData)
            return LicenseInfoFileFallbackOutcome(info: info, failureDescription: failureDescription)
        } catch {
            return blockedOutcome(reason: error.localizedDescription)
        }
    }

    private func blockedOutcome(reason: String) -> LicenseInfoFileFallbackOutcome {
        LicenseInfoFileFallbackOutcome(
            info: LicenseInfoLoadFailurePolicy.failClosedInfo(),
            failureDescription: reason
        )
    }
}
