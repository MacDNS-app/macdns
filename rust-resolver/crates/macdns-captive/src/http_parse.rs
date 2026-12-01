// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! HTTP captive-probe response classification and standard base64 decoding.

use crate::connectivity::CaptiveHttpProbeEvidence;

pub const EXPECTED_SUCCESS_MARKER: &str = "<TITLE>Success</TITLE>";

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_INVALID: u8 = 0xff;
const BASE64_SEXTETS: [u8; 256] = {
    let mut table = [BASE64_INVALID; 256];
    let mut index = 0;
    while index < 64 {
        table[BASE64_ALPHABET[index] as usize] = index as u8;
        index += 1;
    }
    table
};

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

/// Decodes canonical standard base64 (RFC 4648 section 4, padded, no
/// whitespace, zero unused trailing bits). Returns `None` for any other input.
pub fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    if bytes.is_empty() {
        return Some(Vec::new());
    }

    let (body, last) = bytes.split_at(bytes.len() - 4);
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in body.as_chunks::<4>().0 {
        let group = decode_sextets(chunk)?;
        out.extend_from_slice(&group.to_be_bytes()[1..]);
    }

    let padding = match last {
        [_, _, b'=', b'='] => 2,
        [_, _, _, b'='] => 1,
        _ => 0,
    };
    let mut padded = [b'A'; 4];
    padded[..4 - padding].copy_from_slice(&last[..4 - padding]);
    let group = decode_sextets(&padded)?;
    let unused_mask = [0u32, 0xff, 0xffff][padding];
    if group & unused_mask != 0 {
        return None;
    }
    out.extend_from_slice(&group.to_be_bytes()[1..4 - padding]);
    Some(out)
}

fn decode_sextets(chunk: &[u8]) -> Option<u32> {
    let mut group = 0u32;
    for &byte in chunk {
        let value = BASE64_SEXTETS[byte as usize];
        if value == BASE64_INVALID {
            return None;
        }
        group = (group << 6) | u32::from(value);
    }
    Some(group)
}
