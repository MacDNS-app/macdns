// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

/// The Agent's answer to `readFullConfig`: the configuration, or the reason
/// `state.json` could not be served.
///
/// An Agent that reads `state.json` through the configuration core
/// (`build_full_config_read_response`) also sends `extractedRevision` and
/// `canonicalDocumentBase64`, the document with every number exact. An older
/// Agent sends neither, and an older App ignores both: each side of the
/// connection deploys and rolls back on its own.
public struct FullConfigReadResponse: Codable, Equatable, Sendable {

    public enum Status: String, Codable, Sendable {
        case loaded
        /// `state.json` does not hold a valid configuration.
        case invalid
        /// `state.json` could not be read. A later read can succeed.
        case ioFailure
        /// `state.json` was written by a newer MacDNS.
        case incompatibleSchema
    }

    public let status: Status
    /// The configuration as a JSON object. Present only when `status` is `loaded`.
    public let configJSON: Data?
    /// The revision the core read, an exact integer. `nil` from an Agent that
    /// predates it.
    public let extractedRevision: Int64?
    /// Base64 of the configuration with keys sorted and every number as the
    /// file wrote it, for `compare_key_subset`. Without `blocklist`, like
    /// `configJSON`. `nil` from an Agent that predates it.
    public let canonicalDocumentBase64: String?

    public init(
        status: Status,
        configJSON: Data? = nil,
        extractedRevision: Int64? = nil,
        canonicalDocumentBase64: String? = nil
    ) {
        self.status = status
        self.configJSON = configJSON
        self.extractedRevision = extractedRevision
        self.canonicalDocumentBase64 = canonicalDocumentBase64
    }

    /// `nil` when `config` is not JSON-serializable.
    public static func loaded(_ config: [String: Any]) -> FullConfigReadResponse? {
        guard
            FullConfigPayloadPolicy.isValidPayload(config),
            let configJSON = try? JSONSerialization.data(withJSONObject: config)
        else {
            return nil
        }
        return FullConfigReadResponse(status: .loaded, configJSON: configJSON)
    }

    public var config: [String: Any]? {
        guard status == .loaded, let configJSON else { return nil }
        return StateDocumentDecoder.object(from: configJSON)
    }

    public func encoded() throws -> Data {
        try JSONEncoder().encode(self)
    }

    public static func decoded(from data: Data?) -> FullConfigReadResponse? {
        guard let data else { return nil }
        return try? JSONDecoder().decode(FullConfigReadResponse.self, from: data)
    }
}
