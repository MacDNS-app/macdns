// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! HTTP captive-probe response classification.

use crate::connectivity::CaptiveHttpProbeEvidence;

pub const EXPECTED_SUCCESS_MARKER: &str = "<TITLE>Success</TITLE>";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportErrorKind {
    None,
    TooManyRedirects,
    Other,
}

impl TransportErrorKind {
    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "none" => Some(Self::None),
            "too_many_redirects" => Some(Self::TooManyRedirects),
            "other" => Some(Self::Other),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::TooManyRedirects => "too_many_redirects",
            Self::Other => "other",
        }
    }
}

pub fn classify_http_probe(
    transport_error_kind: TransportErrorKind,
    status_code: Option<i64>,
    body: Option<&[u8]>,
) -> CaptiveHttpProbeEvidence {
    match transport_error_kind {
        TransportErrorKind::TooManyRedirects => return CaptiveHttpProbeEvidence::Captive,
        TransportErrorKind::Other => return CaptiveHttpProbeEvidence::Error,
        TransportErrorKind::None => {}
    }

    let Some(status_code) = status_code else {
        return CaptiveHttpProbeEvidence::Error;
    };

    if (300..=399).contains(&status_code) {
        return CaptiveHttpProbeEvidence::Captive;
    }

    if status_code != 200 {
        return CaptiveHttpProbeEvidence::Inconclusive;
    }

    let Some(body_bytes) = body else {
        return CaptiveHttpProbeEvidence::Inconclusive;
    };

    let Ok(body_text) = std::str::from_utf8(body_bytes) else {
        return CaptiveHttpProbeEvidence::Inconclusive;
    };

    if body_text.contains(EXPECTED_SUCCESS_MARKER) {
        CaptiveHttpProbeEvidence::Normal
    } else {
        CaptiveHttpProbeEvidence::Captive
    }
}
