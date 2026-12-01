// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Persisted and transfer models for the MacDNS licensing subsystem.
//!
//! On-disk JSON matches Swift's `JSONCoding.encoder` / `JSONCoding.decoder`:
//! Foundation `Date` values serialize as seconds since the Apple reference date
//! (`2001-01-01T00:00:00Z`, i.e. `unix_epoch_secs - 978_307_200.0`) and `Data`
//! values serialize as canonical standard base64. In-memory Rust timestamps are
//! Unix epoch seconds (`f64`).

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Seconds between the Unix epoch (1970-01-01) and the Apple reference date (2001-01-01).
pub const APPLE_REFERENCE_DATE_OFFSET: f64 = 978_307_200.0;

/// Converts Unix epoch seconds to Apple reference date seconds.
pub fn unix_to_apple_ref(unix_secs: f64) -> f64 {
    unix_secs - APPLE_REFERENCE_DATE_OFFSET
}

/// Converts Apple reference date seconds to Unix epoch seconds.
pub fn apple_ref_to_unix(ref_secs: f64) -> f64 {
    ref_secs + APPLE_REFERENCE_DATE_OFFSET
}

/// License lifecycle status persisted in `license.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LicenseStatus {
    #[serde(rename = "trial")]
    Trial,
    #[serde(rename = "trialExpired")]
    TrialExpired,
    #[serde(rename = "valid")]
    Valid,
    #[serde(rename = "expired")]
    Expired,
    #[serde(rename = "invalid")]
    Invalid,
    #[serde(rename = "unknown")]
    Unknown,
}

impl LicenseStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trial => "trial",
            Self::TrialExpired => "trialExpired",
            Self::Valid => "valid",
            Self::Expired => "expired",
            Self::Invalid => "invalid",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "trial" => Some(Self::Trial),
            "trialExpired" => Some(Self::TrialExpired),
            "valid" => Some(Self::Valid),
            "expired" => Some(Self::Expired),
            "invalid" => Some(Self::Invalid),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Reason the license subsystem latched into fail-closed mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LicenseFailClosedReason {
    #[serde(rename = "stateLoadFailed")]
    StateLoadFailed,
    #[serde(rename = "statePersistenceFailed")]
    StatePersistenceFailed,
    #[serde(rename = "networkGraceExpired")]
    NetworkGraceExpired,
}

impl LicenseFailClosedReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StateLoadFailed => "stateLoadFailed",
            Self::StatePersistenceFailed => "statePersistenceFailed",
            Self::NetworkGraceExpired => "networkGraceExpired",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "stateLoadFailed" => Some(Self::StateLoadFailed),
            "statePersistenceFailed" => Some(Self::StatePersistenceFailed),
            "networkGraceExpired" => Some(Self::NetworkGraceExpired),
            _ => None,
        }
    }
}

/// Signed `validate-key` response stored in `license.json` for offline grace proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseValidationReceipt {
    #[serde(with = "base64_bytes")]
    pub body: Vec<u8>,
    pub date: String,
    pub signature: String,
}

/// Persisted in `license.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LicenseState {
    #[serde(
        rename = "licenseKey",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub license_key: Option<String>,
    #[serde(rename = "licenseId", default, skip_serializing_if = "Option::is_none")]
    pub license_id: Option<String>,
    #[serde(rename = "machineId", default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    pub status: LicenseStatus,
    #[serde(
        rename = "expiresAt",
        default,
        skip_serializing_if = "Option::is_none",
        with = "apple_ref_date_opt"
    )]
    pub expires_at: Option<f64>,
    #[serde(
        rename = "lastValidatedAt",
        default,
        skip_serializing_if = "Option::is_none",
        with = "apple_ref_date_opt"
    )]
    pub last_validated_at: Option<f64>,
    #[serde(
        rename = "deactivationPending",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub deactivation_pending: Option<bool>,
    #[serde(
        rename = "machineReactivationPending",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub machine_reactivation_pending: Option<bool>,
    #[serde(
        rename = "validationReceipt",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub validation_receipt: Option<LicenseValidationReceipt>,
}

impl Default for LicenseState {
    fn default() -> Self {
        Self {
            license_key: None,
            license_id: None,
            machine_id: None,
            status: LicenseStatus::Unknown,
            expires_at: None,
            last_validated_at: None,
            deactivation_pending: Some(false),
            machine_reactivation_pending: Some(false),
            validation_receipt: None,
        }
    }
}

impl LicenseState {
    /// Whether services may run: an unexpired trial or paid license with no
    /// machine reactivation pending.
    pub fn is_active(&self, now_unix: f64) -> bool {
        if self.machine_reactivation_pending == Some(true) {
            return false;
        }
        match self.status {
            LicenseStatus::Trial | LicenseStatus::Valid => match self.expires_at {
                Some(expires) => now_unix < expires,
                None => true,
            },
            LicenseStatus::TrialExpired
            | LicenseStatus::Expired
            | LicenseStatus::Invalid
            | LicenseStatus::Unknown => false,
        }
    }

    pub fn trial_days_remaining(&self, now_unix: f64) -> Option<i64> {
        if self.status != LicenseStatus::Trial {
            return None;
        }
        let expires = self.expires_at?;
        let remaining = ((expires - now_unix) / (24.0 * 60.0 * 60.0)).trunc() as i64;
        Some(remaining.max(0))
    }

    pub fn trial_hours_remaining(&self, now_unix: f64) -> Option<i64> {
        if self.status != LicenseStatus::Trial {
            return None;
        }
        let expires = self.expires_at?;
        let remaining = ((expires - now_unix) / (60.0 * 60.0)).trunc() as i64;
        Some(remaining.max(0))
    }
}

/// Persisted in `license.json.fail-closed`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LicenseFailClosedState {
    pub reason: LicenseFailClosedReason,
    #[serde(
        rename = "engagedAt",
        default,
        skip_serializing_if = "Option::is_none",
        with = "apple_ref_date_opt"
    )]
    pub engaged_at: Option<f64>,
}

/// Persisted in `license.json.admission-journal`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LicenseAdmissionJournalEntry {
    #[serde(rename = "armedAt", with = "apple_ref_date")]
    pub armed_at: f64,
}

/// Persisted in `license.json.trusted-time`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LicenseTrustedTimeMark {
    #[serde(rename = "serverTime", with = "apple_ref_date")]
    pub server_time: f64,
}

/// XPC / App-facing license summary matching `LicenseInfo` in `LicenseModels.swift`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LicenseInfo {
    pub status: LicenseStatus,
    #[serde(rename = "statusDescription")]
    pub status_description: String,
    #[serde(
        rename = "expiresAt",
        default,
        skip_serializing_if = "Option::is_none",
        with = "apple_ref_date_opt"
    )]
    pub expires_at: Option<f64>,
    #[serde(
        rename = "trialDaysRemaining",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub trial_days_remaining: Option<i64>,
    #[serde(
        rename = "trialHoursRemaining",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub trial_hours_remaining: Option<i64>,
    #[serde(
        rename = "licenseKey",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub license_key: Option<String>,
    #[serde(rename = "isServiceAllowed")]
    pub is_service_allowed: bool,
    #[serde(
        rename = "blockReason",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub block_reason: Option<String>,
}

impl LicenseInfo {
    pub fn from_state(
        state: &LicenseState,
        is_service_allowed: bool,
        block_reason: Option<String>,
        now_unix: f64,
    ) -> Self {
        let trial_days_remaining = state.trial_days_remaining(now_unix);
        let trial_hours_remaining = state.trial_hours_remaining(now_unix);
        let status_description = match state.status {
            LicenseStatus::Trial => match trial_days_remaining {
                Some(0) => match trial_hours_remaining {
                    Some(1) => "Trial: 1 hour left".to_string(),
                    Some(hours) => format!("Trial: {hours} hours left"),
                    None => "Trial: expiring soon".to_string(),
                },
                Some(1) => "Trial: 1 day left".to_string(),
                Some(days) => format!("Trial: {days} days left"),
                None => "Trial active".to_string(),
            },
            LicenseStatus::TrialExpired => "Trial expired".to_string(),
            LicenseStatus::Valid => match state.expires_at {
                Some(expires) if now_unix >= expires => "License expired".to_string(),
                Some(expires) => {
                    let remaining = expires - now_unix;
                    let days = (remaining / (24.0 * 60.0 * 60.0)).trunc() as i64;
                    let hours = (remaining / (60.0 * 60.0)).trunc() as i64;
                    if days > 0 {
                        if days == 1 {
                            "Licensed: 1 day left".to_string()
                        } else {
                            format!("Licensed: {days} days left")
                        }
                    } else if hours > 0 {
                        if hours == 1 {
                            "Licensed: 1 hour left".to_string()
                        } else {
                            format!("Licensed: {hours} hours left")
                        }
                    } else {
                        "Licensed: expiring soon".to_string()
                    }
                }
                None => "Licensed".to_string(),
            },
            LicenseStatus::Expired => "License expired".to_string(),
            LicenseStatus::Invalid => "Invalid license".to_string(),
            LicenseStatus::Unknown => "Checking license...".to_string(),
        };

        Self {
            status: state.status,
            status_description,
            expires_at: state.expires_at,
            trial_days_remaining,
            trial_hours_remaining,
            license_key: state.license_key.clone(),
            is_service_allowed,
            block_reason,
        }
    }

    pub fn fail_closed(now_unix: f64) -> Self {
        Self::from_state(&LicenseState::default(), false, None, now_unix)
    }
}

/// One JSON:API error object from a Keygen 4xx response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeygenApiError {
    pub code: Option<String>,
    pub pointer: Option<String>,
    pub detail: Option<String>,
}

impl KeygenApiError {
    /// Parses the `errors` array from a Keygen JSON:API error body.
    pub fn errors_in(body: &[u8]) -> Vec<Self> {
        let Ok(Value::Object(root)) = serde_json::from_slice::<Value>(body) else {
            return Vec::new();
        };
        let Some(Value::Array(items)) = root.get("errors") else {
            return Vec::new();
        };
        if !items.iter().all(Value::is_object) {
            return Vec::new();
        }
        items
            .iter()
            .filter_map(Value::as_object)
            .map(|error| Self {
                code: error.get("code").and_then(Value::as_str).map(str::to_owned),
                pointer: error
                    .get("source")
                    .and_then(Value::as_object)
                    .and_then(|s| s.get("pointer"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                detail: error
                    .get("detail")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            })
            .collect()
    }

    /// The number Keygen appends to limit errors, as in `"... for license (3)"`.
    pub fn trailing_limit(&self) -> Option<i64> {
        let detail = self.detail.as_deref()?;
        let open = detail.rfind('(')?;
        let close = detail.rfind(')')?;
        if open >= close {
            return None;
        }
        detail[open + 1..close].parse::<i64>().ok()
    }

    pub fn contains_code_pointer(errors: &[Self], code: &str, pointer: &str) -> bool {
        errors
            .iter()
            .any(|e| e.code.as_deref() == Some(code) && e.pointer.as_deref() == Some(pointer))
    }

    pub fn first_with_code<'a>(errors: &'a [Self], code: &str) -> Option<&'a Self> {
        errors.iter().find(|e| e.code.as_deref() == Some(code))
    }
}

mod apple_ref_date {
    use super::{apple_ref_to_unix, unix_to_apple_ref};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(unix_secs: &f64, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_f64(unix_to_apple_ref(*unix_secs))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<f64, D::Error>
    where
        D: Deserializer<'de>,
    {
        let ref_secs: f64 = serde::Deserialize::deserialize(deserializer)?;
        if !ref_secs.is_finite() {
            return Err(serde::de::Error::custom("date must be finite"));
        }
        Ok(apple_ref_to_unix(ref_secs))
    }
}

mod apple_ref_date_opt {
    use super::{apple_ref_to_unix, unix_to_apple_ref};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(unix_secs: &Option<f64>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match unix_secs {
            Some(secs) => serializer.serialize_some(&unix_to_apple_ref(*secs)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<f64>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt: Option<f64> = serde::Deserialize::deserialize(deserializer)?;
        match opt {
            Some(ref_secs) if ref_secs.is_finite() => Ok(Some(apple_ref_to_unix(ref_secs))),
            Some(_) => Err(serde::de::Error::custom("date must be finite")),
            None => Ok(None),
        }
    }
}

mod base64_bytes {
    use macdns_config::base64;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&base64::encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let text: String = serde::Deserialize::deserialize(deserializer)?;
        base64::decode(&text).ok_or_else(|| serde::de::Error::custom("invalid base64 data"))
    }
}
