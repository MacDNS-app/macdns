// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Hardware-derived machine fingerprint policy.
//!
//! Derives the 1.x machine identity verbatim (`sha256` of `IOPlatformUUID`,
//! optional `IOPlatformSerialNumber`, and `hw.model` joined by `|`). An absent
//! serial is skipped and only trusted after three identical samples agree.

use ring::digest;

/// Number of identical samples required before trusting an absent serial.
pub const SERIAL_ABSENCE_SAMPLES: usize = 3;

/// Delay in seconds between samples when verifying an absent serial.
pub const SERIAL_ABSENCE_SAMPLE_INTERVAL_SECS: f64 = 1.0;

/// Serial number reading from the platform expert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Serial {
    Present(String),
    Absent,
}

/// One successful read of the platform expert and `hw.model`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareIdentityReading {
    pub platform_uuid: String,
    pub serial: Serial,
    pub model_identifier: String,
}

/// Outcome of resolving this machine's hardware identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MachineIdentityResolution {
    Fingerprint(String),
    /// A hardware read failed or returned an empty required component.
    Unreadable,
    /// Samples disagreed while confirming an absent serial number.
    Unstable,
}

/// Platform-provided hardware identity reader.
pub trait HardwareIdentitySource: Send + Sync {
    fn read(&self) -> Option<HardwareIdentityReading>;
}

/// Computes the 64-char lowercase hex SHA-256 fingerprint for a reading.
///
/// Empty `platform_uuid` or `model_identifier` returns `None`.
pub fn fingerprint(reading: &HardwareIdentityReading) -> Option<String> {
    if reading.platform_uuid.is_empty() || reading.model_identifier.is_empty() {
        return None;
    }

    let mut joined =
        String::with_capacity(reading.platform_uuid.len() + reading.model_identifier.len() + 32);
    joined.push_str(&reading.platform_uuid);
    if let Serial::Present(serial) = &reading.serial {
        joined.push('|');
        joined.push_str(serial);
    }
    joined.push('|');
    joined.push_str(&reading.model_identifier);

    let hash = digest::digest(&digest::SHA256, joined.as_bytes());
    Some(encode_lower_hex(hash.as_ref()))
}

/// Reads the hardware identity once, or [`SERIAL_ABSENCE_SAMPLES`] times when
/// the serial number is absent.
pub fn resolve<R, S>(mut read: R, mut sleep: S) -> MachineIdentityResolution
where
    R: FnMut() -> Option<HardwareIdentityReading>,
    S: FnMut(f64),
{
    let Some(first) = read() else {
        return MachineIdentityResolution::Unreadable;
    };
    if first.serial == Serial::Absent {
        for _ in 1..SERIAL_ABSENCE_SAMPLES {
            sleep(SERIAL_ABSENCE_SAMPLE_INTERVAL_SECS);
            let Some(sample) = read() else {
                return MachineIdentityResolution::Unreadable;
            };
            if sample != first {
                return MachineIdentityResolution::Unstable;
            }
        }
    }
    match fingerprint(&first) {
        Some(fp) => MachineIdentityResolution::Fingerprint(fp),
        None => MachineIdentityResolution::Unreadable,
    }
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
