// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

/// Decodes a configuration document the configuration core produced, such as
/// `ui_document_b64`, into the Foundation objects the App and the Agent use.
///
/// `JSONSerialization` decides every number and container, so values keep the
/// types every reader already expects (an `NSNumber` that is a bool, an
/// integer or a float). It also drops a leading U+FEFF from every string it
/// decodes, escaped or not, which would change a TXT value the user wrote.
/// When the bytes hold U+FEFF at all, the string values come from
/// `JSONDecoder`, which keeps it. Keys cannot be restored that way, because
/// Foundation has already merged `"\u{FEFF}isEnabled"` into `isEnabled`, so
/// the core never hands over a key starting with U+FEFF (`foundation_view` in
/// `macdns_config::store_read`).
public enum StateDocumentDecoder {
    /// The JSON object in `data`, or `nil` when `data` is not one.
    public static func object(from data: Data) -> [String: Any]? {
        guard let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return nil
        }
        guard holdsByteOrderMark(data) else { return object }
        guard let strings = try? JSONDecoder().decode(StringTree.self, from: data) else {
            return nil
        }
        return overlay(strings, on: object) as? [String: Any]
    }

    /// Whether `data` holds the UTF-8 bytes of U+FEFF anywhere.
    private static func holdsByteOrderMark(_ data: Data) -> Bool {
        let mark: [UInt8] = [0xEF, 0xBB, 0xBF]
        return data.withUnsafeBytes { buffer in
            guard let base = buffer.baseAddress else { return false }
            return mark.withUnsafeBytes { needle in
                memmem(base, buffer.count, needle.baseAddress, needle.count) != nil
            }
        }
    }

    /// The strings of a document, in its shape. Every other value is `other`.
    private indirect enum StringTree: Decodable {
        case string(String)
        case array([StringTree])
        case object([String: StringTree])
        case other

        init(from decoder: Decoder) throws {
            let container = try decoder.singleValueContainer()
            if let text = try? container.decode(String.self) {
                self = .string(text)
            } else if let items = try? container.decode([StringTree].self) {
                self = .array(items)
            } else if let members = try? container.decode([String: StringTree].self) {
                self = .object(members)
            } else {
                self = .other
            }
        }
    }

    /// `value` with each of its strings replaced by the one `tree` holds at
    /// the same place.
    private static func overlay(_ tree: StringTree, on value: Any) -> Any {
        switch (tree, value) {
        case (.string(let text), is String):
            return text
        case (.array(let items), let array as [Any]) where items.count == array.count:
            return zip(items, array).map { overlay($0, on: $1) }
        case (.object(let members), let object as [String: Any]):
            var replaced = object
            for (key, child) in object {
                if let tree = members[key] {
                    replaced[key] = overlay(tree, on: child)
                }
            }
            return replaced
        default:
            return value
        }
    }
}
