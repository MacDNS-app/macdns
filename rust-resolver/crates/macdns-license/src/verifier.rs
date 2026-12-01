// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Keygen HTTP response signature verification.
//!
//! Matches `Sources/MacDNSAgent/Services/LicenseResponseVerifier.swift`.

use crate::models::LicenseValidationReceipt;
use macdns_config::base64;
use ring::digest;
use ring::signature::{self, UnparsedPublicKey};
use serde_json::Value;
use std::collections::HashMap;
use std::fmt;

/// Ed25519 verify key of the MacDNS Keygen account (32 bytes / 64 hex chars).
pub const ACCOUNT_PUBLIC_KEY_HEX: &str =
    "c75b0a46d210204b8d34284bebed270a90b2592daf930b530a53e47ccaeec7c1";

/// MacDNS Keygen account UUID.
pub const ACCOUNT_ID: &str = "07ef1cef-27fc-4e94-970a-7c5e89201289";

/// MacDNS Keygen trial policy UUID.
pub const TRIAL_POLICY_ID: &str = "f84203af-417a-4337-9153-2124fdcc2ca8";

/// MacDNS Keygen paid product UUID.
pub const PRODUCT_ID: &str = "b2ace9b9-0a7e-43ca-8866-be62d6ec80e0";

/// Required signed headers list in `Keygen-Signature`.
pub const SIGNED_HEADERS: &str = "(request-target) host date digest";

/// Default freshness window for nonce-less responses (5 minutes).
pub const DEFAULT_FRESHNESS_TOLERANCE_SECS: f64 = 5.0 * 60.0;

/// Expected Keygen API host.
pub const EXPECTED_HOST: &str = "api.keygen.sh";

/// Cryptographic proof that a Keygen API response came from the pinned account.
///
/// Fields stay private to `verifier` so only a verified Keygen response or
/// verified stored receipt can construct an `AuthoritativeEvidence` value.
#[derive(Debug, Clone, PartialEq)]
pub struct AuthoritativeEvidence {
    server_time: f64,
    request_target: String,
    receipt: Option<LicenseValidationReceipt>,
}

impl AuthoritativeEvidence {
    pub const fn server_time(&self) -> f64 {
        self.server_time
    }

    pub fn request_target(&self) -> &str {
        &self.request_target
    }

    pub fn receipt(&self) -> Option<&LicenseValidationReceipt> {
        self.receipt.as_ref()
    }
}

/// Why a Keygen API response could not be trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationFailure {
    VerifyKeyNotConfigured,
    UnexpectedHost(String),
    MalformedRequestTarget,
    MissingSignatureHeader,
    MalformedSignatureHeader,
    UnsupportedAlgorithm(String),
    KeyIdMismatch,
    SignedHeadersMismatch(String),
    MissingDigestHeader,
    DigestMismatch,
    MissingDateHeader,
    MalformedDateHeader,
    StaleResponse,
    FreshnessUnverifiable,
    SignatureMismatch,
    NonceMismatch,
}

impl VerificationFailure {
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::VerifyKeyNotConfigured => "verify_key_not_configured",
            Self::UnexpectedHost(_) => "unexpected_host",
            Self::MalformedRequestTarget => "malformed_request_target",
            Self::MissingSignatureHeader => "missing_signature_header",
            Self::MalformedSignatureHeader => "malformed_signature_header",
            Self::UnsupportedAlgorithm(_) => "unsupported_algorithm",
            Self::KeyIdMismatch => "key_id_mismatch",
            Self::SignedHeadersMismatch(_) => "signed_headers_mismatch",
            Self::MissingDigestHeader => "missing_digest_header",
            Self::DigestMismatch => "digest_mismatch",
            Self::MissingDateHeader => "missing_date_header",
            Self::MalformedDateHeader => "malformed_date_header",
            Self::StaleResponse => "stale_response",
            Self::FreshnessUnverifiable => "freshness_unverifiable",
            Self::SignatureMismatch => "signature_mismatch",
            Self::NonceMismatch => "nonce_mismatch",
        }
    }

    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::UnexpectedHost(host) => Some(host),
            Self::UnsupportedAlgorithm(algorithm) => Some(algorithm),
            Self::SignedHeadersMismatch(headers) => Some(headers),
            _ => None,
        }
    }
}

impl fmt::Display for VerificationFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VerifyKeyNotConfigured => {
                f.write_str("Keygen account verify key is not configured")
            }
            Self::UnexpectedHost(host) => write!(f, "Unexpected license API host: {host}"),
            Self::MalformedRequestTarget => {
                f.write_str("License response has no usable request target")
            }
            Self::MissingSignatureHeader => f.write_str("License response is unsigned"),
            Self::MalformedSignatureHeader => {
                f.write_str("License response signature header is malformed")
            }
            Self::UnsupportedAlgorithm(algorithm) => {
                write!(
                    f,
                    "Unsupported license response signature algorithm: {algorithm}"
                )
            }
            Self::KeyIdMismatch => {
                f.write_str("License response was signed for another Keygen account")
            }
            Self::SignedHeadersMismatch(headers) => {
                write!(f, "License response signed unexpected headers: {headers}")
            }
            Self::MissingDigestHeader => f.write_str("License response has no body digest"),
            Self::DigestMismatch => {
                f.write_str("License response body does not match its digest")
            }
            Self::MissingDateHeader => f.write_str("License response has no date"),
            Self::MalformedDateHeader => f.write_str("License response date is malformed"),
            Self::StaleResponse => {
                f.write_str("License response is outside the accepted freshness window")
            }
            Self::FreshnessUnverifiable => f.write_str(
                "License response freshness cannot be verified: the local clock is not trusted and the response carries no nonce",
            ),
            Self::SignatureMismatch => f.write_str("License response signature is invalid"),
            Self::NonceMismatch => {
                f.write_str("License response replayed a stale validation nonce")
            }
        }
    }
}

impl std::error::Error for VerificationFailure {}

/// Verifies Keygen Ed25519 HTTP response signatures.
#[derive(Debug, Clone)]
pub struct LicenseResponseVerifier {
    public_key: Option<[u8; 32]>,
    account_id: String,
    expected_host: String,
    freshness_tolerance_secs: f64,
}

enum Freshness {
    Nonce(i64),
    Window(Option<f64>),
    Stored,
}

/// Inputs for verifying a live HTTP response from Keygen.
pub struct ResponseVerificationInput<'a> {
    pub method: Option<&'a str>,
    pub url: Option<&'a str>,
    pub signature_header: Option<&'a str>,
    pub digest_header: Option<&'a str>,
    pub date_header: Option<&'a str>,
    pub body: &'a [u8],
    pub expected_nonce: Option<i64>,
    pub now_epoch_secs: Option<f64>,
}

impl LicenseResponseVerifier {
    pub fn new(
        account_id: impl Into<String>,
        public_key_hex: &str,
        expected_host: impl Into<String>,
        freshness_tolerance_secs: f64,
    ) -> Self {
        Self {
            public_key: decode_public_key_hex(public_key_hex),
            account_id: account_id.into(),
            expected_host: expected_host.into(),
            freshness_tolerance_secs,
        }
    }

    pub fn is_configured(&self) -> bool {
        self.public_key.is_some()
    }

    /// Verifies a live Keygen HTTP response.
    pub fn verify_response(
        &self,
        input: &ResponseVerificationInput<'_>,
    ) -> Result<AuthoritativeEvidence, VerificationFailure> {
        let Some(public_key) = self.public_key else {
            return Err(VerificationFailure::VerifyKeyNotConfigured);
        };
        let (request_target, request_host) = self.signed_request(input.method, input.url)?;
        let freshness = match input.expected_nonce {
            Some(nonce) => Freshness::Nonce(nonce),
            None => Freshness::Window(input.now_epoch_secs),
        };
        self.verify_inner(
            &request_target,
            &request_host,
            input.signature_header,
            input.digest_header,
            input.date_header,
            input.body,
            freshness,
            &public_key,
        )
    }

    /// Verifies a stored `validate-key` receipt offline.
    pub fn verify_stored_receipt(
        &self,
        receipt: &LicenseValidationReceipt,
        method: &str,
        url: &str,
    ) -> Result<AuthoritativeEvidence, VerificationFailure> {
        let Some(public_key) = self.public_key else {
            return Err(VerificationFailure::VerifyKeyNotConfigured);
        };
        let (request_target, request_host) = self.signed_request(Some(method), Some(url))?;
        let computed_digest = compute_digest(&receipt.body);
        self.verify_inner(
            &request_target,
            &request_host,
            Some(&receipt.signature),
            Some(&computed_digest),
            Some(&receipt.date),
            &receipt.body,
            Freshness::Stored,
            &public_key,
        )
    }

    fn signed_request(
        &self,
        method: Option<&str>,
        url: Option<&str>,
    ) -> Result<(String, String), VerificationFailure> {
        let Some(url) = url else {
            return Err(VerificationFailure::MalformedRequestTarget);
        };
        let Some(parsed) = parse_http_url(url) else {
            return Err(VerificationFailure::MalformedRequestTarget);
        };
        if !parsed.host.eq_ignore_ascii_case(&self.expected_host) {
            return Err(VerificationFailure::UnexpectedHost(parsed.host.to_string()));
        }
        if parsed.path.is_empty() {
            return Err(VerificationFailure::MalformedRequestTarget);
        }
        let target = match parsed.query {
            Some(query) if !query.is_empty() => format!("{}?{query}", parsed.path),
            _ => parsed.path.to_string(),
        };
        let verb = method.unwrap_or("GET").to_ascii_lowercase();
        Ok((format!("{verb} {target}"), parsed.host.to_string()))
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_inner(
        &self,
        request_target: &str,
        request_host: &str,
        signature_header: Option<&str>,
        digest_header: Option<&str>,
        date_header: Option<&str>,
        body: &[u8],
        freshness: Freshness,
        public_key: &[u8; 32],
    ) -> Result<AuthoritativeEvidence, VerificationFailure> {
        let Some(raw_signature) = signature_header else {
            return Err(VerificationFailure::MissingSignatureHeader);
        };
        let Some(parameters) = parse_signature_header(raw_signature) else {
            return Err(VerificationFailure::MalformedSignatureHeader);
        };
        let Some(algorithm) = parameters.get("algorithm") else {
            return Err(VerificationFailure::MalformedSignatureHeader);
        };
        if algorithm != "ed25519" {
            return Err(VerificationFailure::UnsupportedAlgorithm(
                algorithm.to_string(),
            ));
        }
        if parameters.get("keyid").map(String::as_str) != Some(self.account_id.as_str()) {
            return Err(VerificationFailure::KeyIdMismatch);
        }
        let signed_headers = parameters.get("headers").map(String::as_str).unwrap_or("");
        if signed_headers != SIGNED_HEADERS {
            return Err(VerificationFailure::SignedHeadersMismatch(
                signed_headers.to_string(),
            ));
        }
        let Some(encoded_signature) = parameters.get("signature") else {
            return Err(VerificationFailure::MalformedSignatureHeader);
        };
        let Some(signature_bytes) = base64::decode(encoded_signature) else {
            return Err(VerificationFailure::MalformedSignatureHeader);
        };

        let Some(digest_header) = digest_header else {
            return Err(VerificationFailure::MissingDigestHeader);
        };
        if compute_digest(body) != digest_header {
            return Err(VerificationFailure::DigestMismatch);
        }

        let Some(date_header) = date_header else {
            return Err(VerificationFailure::MissingDateHeader);
        };
        let Some(server_time) = parse_http_date(date_header) else {
            return Err(VerificationFailure::MalformedDateHeader);
        };

        if let Freshness::Window(now) = freshness {
            let Some(now) = now else {
                return Err(VerificationFailure::FreshnessUnverifiable);
            };
            if (server_time - now).abs() > self.freshness_tolerance_secs {
                return Err(VerificationFailure::StaleResponse);
            }
        }

        let signing_string = format!(
            "(request-target): {request_target}\nhost: {request_host}\ndate: {date_header}\ndigest: {digest_header}"
        );
        let verifier = UnparsedPublicKey::new(&signature::ED25519, public_key);
        if verifier
            .verify(signing_string.as_bytes(), &signature_bytes)
            .is_err()
        {
            return Err(VerificationFailure::SignatureMismatch);
        }

        let receipt = match freshness {
            Freshness::Nonce(expected_nonce) => {
                if extract_nonce(body) != Some(expected_nonce) {
                    return Err(VerificationFailure::NonceMismatch);
                }
                Some(LicenseValidationReceipt {
                    body: body.to_vec(),
                    date: date_header.to_string(),
                    signature: raw_signature.to_string(),
                })
            }
            Freshness::Stored => Some(LicenseValidationReceipt {
                body: body.to_vec(),
                date: date_header.to_string(),
                signature: raw_signature.to_string(),
            }),
            Freshness::Window(_) => None,
        };

        Ok(AuthoritativeEvidence {
            server_time,
            request_target: request_target.to_string(),
            receipt,
        })
    }
}

/// Computes `sha-256=<base64(sha256(body))>`.
pub fn compute_digest(body: &[u8]) -> String {
    let hash = digest::digest(&digest::SHA256, body);
    format!("sha-256={}", base64::encode(hash.as_ref()))
}

/// Parses `key="value"` pairs out of a draft HTTP signature header.
pub fn parse_signature_header(raw: &str) -> Option<HashMap<String, String>> {
    let mut parameters = HashMap::new();
    let mut rest = raw;

    loop {
        rest = rest.trim_start_matches(|c: char| c == ',' || c.is_whitespace());
        if rest.is_empty() {
            break;
        }
        let eq_pos = rest.find('=')?;
        let key = rest[..eq_pos].trim();
        if key.is_empty() {
            return None;
        }
        let after_eq = &rest[eq_pos + 1..];
        let after_open = after_eq.strip_prefix('"')?;
        let close_pos = after_open.find('"')?;
        let value = &after_open[..close_pos];
        parameters.insert(key.to_string(), value.to_string());
        rest = &after_open[close_pos + 1..];
    }

    if parameters.is_empty() {
        None
    } else {
        Some(parameters)
    }
}

/// Parses an RFC 7231 IMF-fixdate header (`"EEE, dd MMM yyyy HH:mm:ss GMT"`) to
/// Unix epoch seconds.
pub fn parse_http_date(value: &str) -> Option<f64> {
    let mut parts = value.split(' ');
    let dow_token = parts.next()?;
    let day_token = parts.next()?;
    let month_token = parts.next()?;
    let year_token = parts.next()?;
    let time_token = parts.next()?;
    let tz_token = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let expected_dow: i64 = match dow_token {
        "Sun," => 0,
        "Mon," => 1,
        "Tue," => 2,
        "Wed," => 3,
        "Thu," => 4,
        "Fri," => 5,
        "Sat," => 6,
        _ => return None,
    };

    if day_token.len() != 2 || !day_token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let day: u32 = day_token.parse().ok()?;

    let month: u32 = match month_token {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };

    if year_token.len() != 4 || !year_token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: i32 = year_token.parse().ok()?;
    if day == 0 || day > days_in_month(year, month) {
        return None;
    }

    let time_bytes = time_token.as_bytes();
    if time_bytes.len() != 8 || time_bytes[2] != b':' || time_bytes[5] != b':' {
        return None;
    }
    let hour: u32 = time_token[0..2].parse().ok()?;
    let minute: u32 = time_token[3..5].parse().ok()?;
    let second: u32 = time_token[6..8].parse().ok()?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }

    if tz_token != "GMT" && tz_token != "UTC" {
        return None;
    }

    let days = days_from_civil(year, month, day);
    // 1970-01-01 was a Thursday (4).
    let actual_dow = (days + 4).rem_euclid(7);
    if actual_dow != expected_dow {
        return None;
    }

    let secs = days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second);
    Some(secs as f64)
}

/// Parses an ISO 8601 internet timestamp with or without fractional seconds.
pub fn parse_iso8601_date(value: &str) -> Option<f64> {
    if !value.is_ascii() {
        return None;
    }
    let bytes = value.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || (bytes[10] != b'T' && bytes[10] != b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i32 = value[0..4].parse().ok()?;
    let month: u32 = value[5..7].parse().ok()?;
    let day: u32 = value[8..10].parse().ok()?;
    let hour: u32 = value[11..13].parse().ok()?;
    let minute: u32 = value[14..16].parse().ok()?;
    let second: u32 = value[17..19].parse().ok()?;

    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }

    let mut rest = &value[19..];
    let mut frac_secs = 0.0_f64;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if digits_len == 0 {
            return None;
        }
        let frac_str = format!("0.{}", &after_dot[..digits_len]);
        frac_secs = frac_str.parse::<f64>().ok()?;
        rest = &after_dot[digits_len..];
    }

    let tz_offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6 && (rest.starts_with('+') || rest.starts_with('-')) {
        let rb = rest.as_bytes();
        if rb[3] != b':' {
            return None;
        }
        let sign = if rb[0] == b'-' { -1 } else { 1 };
        let tz_h: i64 = rest[1..3].parse().ok()?;
        let tz_m: i64 = rest[4..6].parse().ok()?;
        if tz_h > 23 || tz_m > 59 {
            return None;
        }
        sign * (tz_h * 3_600 + tz_m * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let whole_secs =
        days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second)
            - tz_offset_secs;
    Some(whole_secs as f64 + frac_secs)
}

fn extract_nonce(body: &[u8]) -> Option<i64> {
    let Value::Object(root) = serde_json::from_slice::<Value>(body).ok()? else {
        return None;
    };
    root.get("meta")?.as_object()?.get("nonce")?.as_i64()
}

fn decode_public_key_hex(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    for (slot, pair) in out.iter_mut().zip(pairs) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

struct ParsedUrl<'a> {
    host: &'a str,
    path: &'a str,
    query: Option<&'a str>,
}

fn parse_http_url(raw: &str) -> Option<ParsedUrl<'_>> {
    let scheme_end = raw.find("://")?;
    let scheme = &raw[..scheme_end];
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
    {
        return None;
    }
    let after_scheme = &raw[scheme_end + 3..];
    let auth_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    let rest = &after_scheme[auth_end..];

    let host_port = match authority.rfind('@') {
        Some(at) => &authority[at + 1..],
        None => authority,
    };
    let host = if let Some(after_bracket) = host_port.strip_prefix('[') {
        let close = after_bracket.find(']')?;
        &after_bracket[..close]
    } else {
        match host_port.find(':') {
            Some(colon) => &host_port[..colon],
            None => host_port,
        }
    };
    if host.is_empty() {
        return None;
    }

    let without_fragment = match rest.find('#') {
        Some(hash) => &rest[..hash],
        None => rest,
    };
    let (path, query) = match without_fragment.find('?') {
        Some(q) => (&without_fragment[..q], Some(&without_fragment[q + 1..])),
        None => (without_fragment, None),
    };

    Some(ParsedUrl { host, path, query })
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Days since 1970-01-01 (Howard Hinnant's civil-to-days algorithm).
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
