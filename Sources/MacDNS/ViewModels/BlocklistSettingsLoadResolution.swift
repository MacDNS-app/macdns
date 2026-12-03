// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

/// Which source a blocklist settings load applies. The core decides
/// (`blocklist_settings_load_source`): the Agent's settings win, `state.json`
/// is read only when the core asks for it, and when both fail the settings
/// stay unavailable, so in-memory defaults cannot overwrite the user's
/// categories. When the core cannot answer they stay unavailable too.
enum BlocklistSettingsLoadResolution: Equatable {
    case apply(BlocklistSettings)
    case keepUnavailable

    static func resolve(
        agentSettings: BlocklistSettings?,
        fileSettings: () -> BlocklistSettings?
    ) -> BlocklistSettingsLoadResolution {
        switch source(agentHasSettings: agentSettings != nil, fileHasSettings: nil) {
        case "apply_agent":
            return agentSettings.map(Self.apply) ?? .keepUnavailable
        case "read_file":
            let file = fileSettings()
            guard source(agentHasSettings: agentSettings != nil, fileHasSettings: file != nil) == "apply_file",
                let file
            else { return .keepUnavailable }
            return .apply(file)
        default:
            return .keepUnavailable
        }
    }

    private static func source(agentHasSettings: Bool, fileHasSettings: Bool?) -> String? {
        let op = "blocklist_settings_load_source"
        let meta: [String: Any] = [
            "op": op,
            "agent_has_settings": agentHasSettings,
            "file_has_settings": fileHasSettings.map { $0 as Any } ?? NSNull(),
        ]
        return try? ConfigOp.run(meta).flatMap { ConfigOp.nullableString($0, "resolution", op: op) }.get()
    }
}
