// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

/// What one read of the platform expert and `hw.model` reported.
///
/// A reader returns nil when any read fails, so `Serial.absent` only ever
/// comes from a read that succeeded without a serial number.
struct HardwareIdentityReading: Equatable, Sendable {
    enum Serial: Equatable, Sendable {
        case present(String)
        case absent
    }

    let platformUUID: String
    let serial: Serial
    let modelIdentifier: String
}

enum MachineIdentityResolution: Equatable, Sendable {
    case fingerprint(String)
    /// A hardware read failed.
    case unreadable
    /// The serial number was missing and then came back, so neither value can
    /// be trusted as this Mac's identity.
    case unstable
}

/// Derives the machine identity used as the Keygen trial key and machine
/// fingerprint.
///
/// The identity is derived from the hardware on every use and never stored:
/// `license.json` is user-writable, and a stored fingerprint would let anyone
/// mint a new trial by editing it. The formula is the one 1.x used, so a later
/// change cannot migrate through a stored value and has to try this formula
/// before allocating a trial or a seat.
enum MachineFingerprintPolicy {
    static let serialAbsenceSamples = 3
    static let serialAbsenceSampleInterval: TimeInterval = 1

    /// `sha256` of the components IOKit returned, verbatim, joined by `|`. An
    /// absent serial is skipped, exactly as 1.x did, so a Mac without one keeps
    /// the trial and seat it already holds.
    static func fingerprint(
        for reading: HardwareIdentityReading,
        dylib: CoreDylib = .shared
    ) -> String? {
        let serialValue: Any
        switch reading.serial {
        case .present(let serial):
            serialValue = serial
        case .absent:
            serialValue = NSNull()
        }
        let meta: [String: Any] = [
            "op": "fingerprint_compute",
            "platform_uuid": reading.platformUUID,
            "serial": serialValue,
            "model_identifier": reading.modelIdentifier,
        ]
        guard
            case .success(let data) = LicenseOp.run(meta, dylib: dylib),
            case .success(let fingerprint) = LicenseOp.nullableString(
                data,
                "fingerprint",
                op: "fingerprint_compute"
            )
        else {
            return nil
        }
        return fingerprint
    }

    /// Reads the macOS hardware identity via the Rust core (`IOPlatformExpertDevice`
    /// and `sysctlbyname("hw.model")`). Fails closed (`nil`) when the core or
    /// hardware properties are unreadable.
    static func readMacOSHardwareIdentity(
        dylib: CoreDylib = .shared
    ) -> HardwareIdentityReading? {
        let op = "hardware_read_macos"
        guard
            case .success(let data) = LicenseOp.run(["op": op], dylib: dylib),
            case .success(true) = LicenseOp.boolean(data, "readable", op: op),
            case .success(let platformUUID?) = LicenseOp.nullableString(
                data,
                "platform_uuid",
                op: op
            ),
            case .success(let serialString) = LicenseOp.nullableString(
                data,
                "serial",
                op: op
            ),
            case .success(let modelIdentifier?) = LicenseOp.nullableString(
                data,
                "model_identifier",
                op: op
            )
        else {
            return nil
        }
        let serial: HardwareIdentityReading.Serial =
            serialString.map { .present($0) } ?? .absent
        return HardwareIdentityReading(
            platformUUID: platformUUID,
            serial: serial,
            modelIdentifier: modelIdentifier
        )
    }

    /// Reads the hardware identity once, or several times when the serial is
    /// absent. A misread absence would create a trial or take a seat under
    /// another identity, so it counts only when every sample agrees.
    static func resolve(
        read: () async -> HardwareIdentityReading?,
        sleep: (TimeInterval) async -> Void,
        dylib: CoreDylib = .shared
    ) async -> MachineIdentityResolution {
        guard let first = await read() else { return .unreadable }
        if first.serial == .absent {
            for _ in 1..<serialAbsenceSamples {
                await sleep(serialAbsenceSampleInterval)
                guard let sample = await read() else { return .unreadable }
                guard sample == first else { return .unstable }
            }
        }
        guard let fingerprint = fingerprint(for: first, dylib: dylib) else {
            return .unreadable
        }
        return .fingerprint(fingerprint)
    }
}
