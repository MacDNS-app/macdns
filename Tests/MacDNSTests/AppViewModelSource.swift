// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

/// Source text for the tests that read `AppViewModel`'s code.
enum AppViewModelSource {
    /// The text of `file`. For `AppViewModel.swift`, the text of every
    /// `AppViewModel*.swift` beside it, main file first, because the view
    /// model is split into `AppViewModel+<Area>.swift` extensions.
    static func read(_ file: URL) throws -> String {
        guard file.lastPathComponent == "AppViewModel.swift" else {
            return try String(contentsOf: file, encoding: .utf8)
        }
        let directory = file.deletingLastPathComponent()
        return try FileManager.default.contentsOfDirectory(atPath: directory.path)
            .filter { $0.hasPrefix("AppViewModel") && $0.hasSuffix(".swift") }
            .sorted { ($0 == file.lastPathComponent ? 0 : 1, $0) < ($1 == file.lastPathComponent ? 0 : 1, $1) }
            .map { try String(contentsOf: directory.appendingPathComponent($0), encoding: .utf8) }
            .joined(separator: "\n")
    }
}
