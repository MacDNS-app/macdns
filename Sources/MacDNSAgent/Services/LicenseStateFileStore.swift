// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

/// Typed outcome of reading `license.json`.
///
/// A corrupt or unreadable file is never normalized into an empty state:
/// callers must latch fail-closed instead of treating it as a fresh install.
enum LicenseStateFileLoadResult {
    case missing
    case loaded(LicenseState)
    case invalid(String)
    case ioFailure(String)
}

enum LicenseFailClosedStateFileLoadResult {
    case missing
    case loaded(LicenseFailClosedState)
    case invalid(String)
    case ioFailure(String)
}

enum LicenseAdmissionJournalFileLoadResult {
    case missing
    case loaded(LicenseAdmissionJournalEntry)
    case invalid(String)
    case ioFailure(String)
}

/// Typed outcome of reading the trusted-time high-water mark.
///
/// "Never recorded" and "recorded but unreadable" are different facts. The
/// second is a tamper or I/O signal and must never degrade into the permissive
/// case where any wall clock is accepted. `lockFailure` means the read
/// transaction never opened, so nothing about the mark is known. The whole
/// license directory is then unusable and `load()` already latches fail-closed.
///
/// `missingWithPersistedLicense` separates a genuinely fresh installation from a
/// license that predates the sidecar or lost it. It carries the verified server
/// time that license already holds, so the mark can be rebuilt from it instead of
/// being lost. Both files are read inside the same exclusive lock, so the pair
/// cannot be observed mid-write.
enum LicenseTrustedTimeMarkLoadResult {
    case missing
    case missingWithPersistedLicense(lastValidatedAt: Date?)
    case loaded(LicenseTrustedTimeMark)
    case invalid(String)
    case ioFailure(String)
    case lockFailure(String)
}

struct LicenseAdmissionJournalEntry: Codable, Equatable, Sendable {
    let armedAt: Date
}

struct LicenseFailClosedState: Codable, Equatable, Sendable {
    let reason: LicenseFailClosedReason
    let engagedAt: Date?
}

/// Highest verified server time observed so far. Persisted so a wall-clock
/// rollback across boots is detectable.
struct LicenseTrustedTimeMark: Codable, Equatable, Sendable {
    let serverTime: Date
}

/// Reads and writes the persisted license state and its fail-closed sidecars
/// through the Rust license core, which owns locking and atomic `0600` writes.
struct LicenseStateFileStore {
    let path: URL
    let dylib: CoreDylib

    var failClosedPath: URL {
        path.appendingPathExtension("fail-closed")
    }

    var admissionJournalPath: URL {
        path.appendingPathExtension("admission-journal")
    }

    var trustedTimePath: URL {
        path.appendingPathExtension("trusted-time")
    }

    init(path: URL, dylib: CoreDylib = .shared) {
        self.path = path
        self.dylib = dylib
    }

    func load() -> LicenseStateFileLoadResult {
        switch loadJSON(op: "store_load_license", as: LicenseState.self) {
        case .missing:
            return .missing
        case .loaded(let state):
            return .loaded(state)
        case .invalid(let reason):
            return .invalid(reason)
        case .ioFailure(let reason):
            return .ioFailure(reason)
        }
    }

    func save(_ state: LicenseState) -> Bool {
        saveJSON(op: "store_save_license", value: state, label: "license state")
    }

    func loadAdmissionJournal() -> LicenseAdmissionJournalFileLoadResult {
        switch loadJSON(
            op: "store_load_admission_journal",
            as: LicenseAdmissionJournalEntry.self
        ) {
        case .missing:
            return .missing
        case .loaded(let entry):
            return .loaded(entry)
        case .invalid(let reason):
            return .invalid(reason)
        case .ioFailure(let reason):
            return .ioFailure(reason)
        }
    }

    func saveAdmissionJournal(_ entry: LicenseAdmissionJournalEntry) -> Bool {
        saveJSON(
            op: "store_save_admission_journal",
            value: entry,
            label: "license admission journal"
        )
    }

    func clearAdmissionJournal() -> Bool {
        clearFile(
            op: "store_clear_admission_journal",
            label: "license admission journal"
        )
    }

    func loadFailClosedState() -> LicenseFailClosedStateFileLoadResult {
        switch loadJSON(
            op: "store_load_fail_closed",
            as: LicenseFailClosedState.self
        ) {
        case .missing:
            return .missing
        case .loaded(let state):
            return .loaded(state)
        case .invalid(let reason):
            return .invalid(reason)
        case .ioFailure(let reason):
            return .ioFailure(reason)
        }
    }

    func saveFailClosedState(_ state: LicenseFailClosedState) -> Bool {
        saveJSON(
            op: "store_save_fail_closed",
            value: state,
            label: "license fail-closed state"
        )
    }

    func clearFailClosedState() -> Bool {
        clearFile(
            op: "store_clear_fail_closed",
            label: "license fail-closed state"
        )
    }

    func loadTrustedTimeMark() -> LicenseTrustedTimeMarkLoadResult {
        let op = "store_load_trusted_time_mark"
        let meta: [String: Any] = [
            "op": op,
            "path": path.path,
        ]
        switch LicenseOp.run(meta, dylib: dylib) {
        case .failure(let error):
            return .lockFailure(error.localizedDescription)
        case .success(let data):
            guard
                case .success(let outcome) = LicenseOp.string(data, "outcome", op: op),
                case .success(let markSecs) = LicenseOp.nullableDouble(
                    data,
                    "mark_epoch_secs",
                    op: op
                ),
                case .success(let lastValidatedSecs) = LicenseOp.nullableDouble(
                    data,
                    "last_validated_epoch_secs",
                    op: op
                ),
                case .success(let reason) = LicenseOp.nullableString(
                    data,
                    "reason",
                    op: op
                )
            else {
                return .lockFailure("Malformed trusted time mark response from core")
            }

            switch outcome {
            case "missing":
                return .missing
            case "missing_with_persisted_license":
                return .missingWithPersistedLicense(
                    lastValidatedAt: lastValidatedSecs.map {
                        Date(timeIntervalSince1970: $0)
                    }
                )
            case "loaded":
                guard let markSecs else {
                    return .invalid("Missing trusted time mark timestamp")
                }
                return .loaded(
                    LicenseTrustedTimeMark(
                        serverTime: Date(timeIntervalSince1970: markSecs)
                    )
                )
            case "invalid":
                return .invalid(reason ?? "Invalid trusted time mark")
            case "io_failure":
                return .ioFailure(reason ?? "I/O failure reading trusted time mark")
            case "lock_failure":
                return .lockFailure(reason ?? "Lock failure reading trusted time mark")
            default:
                return .lockFailure("Unexpected trusted time mark outcome: \(outcome)")
            }
        }
    }

    func saveTrustedTimeMark(_ mark: LicenseTrustedTimeMark) -> Bool {
        let op = "store_save_trusted_time_mark"
        let meta: [String: Any] = [
            "op": op,
            "path": path.path,
            "server_time_epoch_secs": mark.serverTime.timeIntervalSince1970,
        ]
        switch LicenseOp.run(meta, dylib: dylib) {
        case .success(let data):
            if case .success(true) = LicenseOp.boolean(data, "saved", op: op) {
                return true
            }
            AgentLogger.shared.error("Failed to save trusted license time")
            return false
        case .failure(let error):
            AgentLogger.shared.error(
                "Failed to save trusted license time: \(error.localizedDescription)"
            )
            return false
        }
    }

    private enum DecodedLoadResult<T> {
        case missing
        case loaded(T)
        case invalid(String)
        case ioFailure(String)
    }

    private func loadJSON<T: Decodable>(
        op: String,
        as type: T.Type
    ) -> DecodedLoadResult<T> {
        let meta: [String: Any] = [
            "op": op,
            "path": path.path,
        ]
        switch LicenseOp.run(meta, dylib: dylib) {
        case .failure(let error):
            return .ioFailure(error.localizedDescription)
        case .success(let data):
            guard
                case .success(let outcome) = LicenseOp.string(data, "outcome", op: op),
                case .success(let jsonB64) = LicenseOp.nullableString(
                    data,
                    "json_b64",
                    op: op
                ),
                case .success(let reason) = LicenseOp.nullableString(
                    data,
                    "reason",
                    op: op
                )
            else {
                return .ioFailure("Malformed store response from core")
            }

            switch outcome {
            case "missing":
                return .missing
            case "loaded":
                guard let jsonB64, let raw = Data(base64Encoded: jsonB64) else {
                    return .ioFailure("Malformed base64 payload from core")
                }
                do {
                    return .loaded(try JSONCoding.decoder.decode(type, from: raw))
                } catch {
                    return .invalid(error.localizedDescription)
                }
            case "invalid":
                return .invalid(reason ?? "Invalid JSON payload")
            case "io_failure":
                return .ioFailure(reason ?? "I/O failure")
            default:
                return .ioFailure("Unexpected store outcome: \(outcome)")
            }
        }
    }

    private func saveJSON<T: Encodable>(
        op: String,
        value: T,
        label: String
    ) -> Bool {
        let encoded: Data
        do {
            encoded = try JSONCoding.encoder.encode(value)
        } catch {
            AgentLogger.shared.error(
                "Failed to encode \(label): \(error.localizedDescription)"
            )
            return false
        }

        let meta: [String: Any] = [
            "op": op,
            "path": path.path,
            "json_b64": encoded.base64EncodedString(),
        ]
        switch LicenseOp.run(meta, dylib: dylib) {
        case .success(let data):
            if case .success(true) = LicenseOp.boolean(data, "saved", op: op) {
                return true
            }
            AgentLogger.shared.error("Failed to save \(label)")
            return false
        case .failure(let error):
            AgentLogger.shared.error(
                "Failed to save \(label): \(error.localizedDescription)"
            )
            return false
        }
    }

    private func clearFile(op: String, label: String) -> Bool {
        let meta: [String: Any] = [
            "op": op,
            "path": path.path,
        ]
        switch LicenseOp.run(meta, dylib: dylib) {
        case .success(let data):
            if case .success(true) = LicenseOp.boolean(data, "cleared", op: op) {
                return true
            }
            AgentLogger.shared.error("Failed to clear \(label)")
            return false
        case .failure(let error):
            AgentLogger.shared.error(
                "Failed to clear \(label): \(error.localizedDescription)"
            )
            return false
        }
    }
}
