// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

/// The App's own read of `state.json`, used only while the Agent cannot run.
///
/// The configuration core's `load_and_validate_state_file` reads the file's
/// bytes under `state.json.lock`, so Foundation never decodes the file itself:
/// numbers keep their exact value, a file above 16 MiB is an I/O failure, and
/// nothing on disk changes. The App gets the document it shows and edits,
/// without `blocklist`, the same document with every number exact for
/// comparing edits, and the blocklist settings, each decoded here only for
/// its shape. When the core gives no usable answer the file may still be
/// valid, so the read is an I/O failure, never an invalid configuration.
enum StateFileFallbackRead {
    struct Document {
        let config: [String: Any]
        let canonicalDocument: Data
        let blocklistSettings: BlocklistSettingsTransactionPolicy.PersistedSettings
    }

    case missing
    case valid(Document)
    case invalidConfiguration
    case ioFailure

    var outcome: PersistedStateFileLoadOutcome {
        switch self {
        case .missing: return .missing
        case .valid(let document): return .valid(document.config)
        case .invalidConfiguration: return .invalidConfiguration
        case .ioFailure: return .ioFailure
        }
    }

    var authoritative: AuthoritativeConfig? {
        guard case .valid(let document) = self else { return nil }
        return AuthoritativeConfig(
            displayConfig: document.config,
            provenance: .rustExact(canonicalDocument: document.canonicalDocument)
        )
    }

    static func read(
        stateFile: URL,
        dbBasePath: String,
        dylib: CoreDylib = .shared
    ) -> StateFileFallbackRead {
        let op = "load_and_validate_state_file"
        let logger = AppLogger.shared.viewModel
        let meta: [String: Any] = ["op": op, "state_path": stateFile.path, "assume_locked": false]
        guard case .success(let data) = ConfigOp.store(meta, dylib: dylib) else {
            // `ConfigOp` logged why.
            return .ioFailure
        }
        let reason = data["reason"] as? String ?? "no reason given"
        switch data["status"] as? String {
        case "missing":
            return .missing
        case "valid":
            guard let document = document(from: data, dbBasePath: dbBasePath) else {
                logger.error("\(ConfigOpError.malformedExchange(op: op).localizedDescription, privacy: .public)")
                return .ioFailure
            }
            if data["reason"] != nil {
                logger.debug("State file read: \(reason, privacy: .public)")
            }
            return .valid(document)
        case "invalid_configuration":
            logger.error("Failed to read state file: \(reason, privacy: .public)")
            return .invalidConfiguration
        default:
            logger.error("Failed to read state file: \(reason, privacy: .public)")
            return .ioFailure
        }
    }

    private static func document(from data: [String: Any], dbBasePath: String) -> Document? {
        guard
            data["extracted_revision"] is NSNumber,
            let ui = (data["ui_document_b64"] as? String).flatMap({ Data(base64Encoded: $0) }),
            let config = StateDocumentDecoder.object(from: ui),
            let canonical = (data["canonical_document_b64"] as? String).flatMap({ Data(base64Encoded: $0) })
        else {
            return nil
        }
        let settings: BlocklistSettingsTransactionPolicy.PersistedSettings
        switch data["blocklist_settings_status"] as? String {
        case "missing":
            settings = .missing
        case "malformed":
            settings = .malformed
        case "valid":
            guard
                let encoded = (data["blocklist_settings_b64"] as? String).flatMap({ Data(base64Encoded: $0) }),
                let fragment = try? JSONDecoder().decode(BlocklistFragment.self, from: encoded)
            else {
                return nil
            }
            settings = .valid(
                BlocklistSettings(
                    enabled: fragment.enabled,
                    categories: fragment.categories,
                    dbBasePath: dbBasePath,
                    lastUpdated: fragment.lastUpdated.map { Date(timeIntervalSinceReferenceDate: $0) }
                )
            )
        default:
            return nil
        }
        return Document(config: config, canonicalDocument: canonical, blocklistSettings: settings)
    }

    /// The `blocklist` fragment as the core returns it, already checked
    /// against the settings grammar.
    private struct BlocklistFragment: Decodable {
        let enabled: Bool
        let categories: [CategoryConfig]
        let lastUpdated: Double?

        private enum CodingKeys: String, CodingKey {
            case enabled
            case categories
            case lastUpdated = "last_updated"
        }
    }
}
