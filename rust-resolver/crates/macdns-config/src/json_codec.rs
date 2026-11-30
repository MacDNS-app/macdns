// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Depth-bounded JSON parser for the configuration ABI and for `state.json`.
//!
//! The parser keeps its nesting on an explicit heap stack, so a hostile
//! document can never exhaust the caller's thread stack: the depth limit is
//! enforced before a container is opened, and nothing here recurses.
//!
//! Two entry points share one grammar:
//!
//! - [`parse`] reads ABI parts: strict RFC 8259 over an already validated
//!   UTF-8 `&str`. No BOM, no comments, no trailing commas.
//! - [`parse_disk`] reads files written by any MacDNS build or by hand. It
//!   detects UTF-8, UTF-16 and UTF-32 with or without a byte order mark
//!   (RFC 4627 section 3) and accepts one trailing comma before `]` or `}`,
//!   so `{"schemaVersion":2,}` is still read as a newer schema instead of as
//!   garbage. Comments stay invalid.
//!
//! Both reject lone surrogates and unescaped control characters. Numbers keep
//! their source lexeme (`RawNumber`), so no precision is lost before an op
//! decides how to read them (decision 6 of the Wave 1 plan: exact decimals,
//! never `f64`). In an object with a repeated key the first occurrence wins,
//! matching Foundation's `JSONSerialization`.
//!
//! Depth counts open containers: a scalar is depth 0, `{}` and `[]` are depth 1,
//! `{"a":[1]}` is depth 2.

use std::borrow::Cow;
use std::collections::HashSet;

/// Deepest nesting a configuration document may have (Foundation's
/// `JSONSerialization` decode limit).
pub const MAX_JSON_DEPTH: usize = 512;

/// A parsed JSON value. Numbers stay as their RFC 8259 lexeme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawJsonValue {
    Null,
    Bool(bool),
    Number(RawNumber),
    String(String),
    Array(Vec<RawJsonValue>),
    Object(JsonObject),
}

impl RawJsonValue {
    pub fn as_object(&self) -> Option<&JsonObject> {
        match self {
            Self::Object(object) => Some(object),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text),
            _ => None,
        }
    }
}

/// A JSON number exactly as written in the source, already checked against the
/// RFC 8259 number grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawNumber(String);

impl RawNumber {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The exact value as a plain RFC 8259 decimal (decision 6): no exponent,
    /// no leading zeros, no trailing fractional zeros, and `0` for every zero.
    /// `1e16` is `10000000000000000`, `7.10000000000000000` is `7.1`, and
    /// `2.0000000000000001` keeps all of its digits.
    ///
    /// `None` when the result would be longer than `max_len` bytes. The length
    /// is computed before anything is built, so `1e999999999` costs nothing.
    pub fn to_exact_decimal(&self, max_len: usize) -> Option<String> {
        let lexeme = self.0.as_bytes();
        let negative = lexeme.first() == Some(&b'-');
        let body = if negative { &lexeme[1..] } else { lexeme };
        let mantissa_end = body
            .iter()
            .position(|b| matches!(b, b'e' | b'E'))
            .unwrap_or(body.len());
        let (mantissa, exponent_part) = body.split_at(mantissa_end);
        let (int_digits, frac_digits) = match mantissa.iter().position(|&b| b == b'.') {
            Some(dot) => (&mantissa[..dot], &mantissa[dot + 1..]),
            None => (mantissa, &mantissa[mantissa.len()..]),
        };

        let digits: Vec<u8> = int_digits.iter().chain(frac_digits).copied().collect();
        let first = digits.iter().position(|&b| b != b'0');
        let Some(first) = first else {
            return (max_len >= 1).then(|| "0".to_owned());
        };
        let last = digits.iter().rposition(|&b| b != b'0').unwrap_or(first);
        let significant = &digits[first..=last];

        // value = significant * 10^scale. The exponent saturates: any
        // exponent too large for i64 is far beyond every length limit.
        let written_exponent = parse_exponent(exponent_part);
        let trailing_zeros = (digits.len() - 1 - last) as i128;
        let scale = written_exponent - frac_digits.len() as i128 + trailing_zeros;

        let count = significant.len() as i128;
        let sign_len = i128::from(negative);
        let len = if scale >= 0 {
            sign_len + count + scale
        } else if -scale < count {
            sign_len + count + 1
        } else {
            sign_len + 2 + (-scale)
        };
        if len > max_len as i128 {
            return None;
        }

        let mut out = String::with_capacity(len as usize);
        if negative {
            out.push('-');
        }
        // `significant` is ASCII digits by construction.
        let significant = std::str::from_utf8(significant).ok()?;
        if scale >= 0 {
            out.push_str(significant);
            out.extend(std::iter::repeat_n('0', scale as usize));
        } else if -scale < count {
            let split = (count + scale) as usize;
            out.push_str(&significant[..split]);
            out.push('.');
            out.push_str(&significant[split..]);
        } else {
            out.push_str("0.");
            out.extend(std::iter::repeat_n('0', (-scale - count) as usize));
            out.push_str(significant);
        }
        Some(out)
    }

    /// The value as an `i64` when it is exactly an integer in range, whatever
    /// its spelling: `2`, `2.0`, `2e0`, `92233720368547758e2` and
    /// `0.092233720368547758e20` are integers, `1.5` and `2.0000000000000001`
    /// are not, and `-0` is `0`.
    pub fn to_exact_i64(&self) -> Option<i64> {
        // `-9223372036854775808`, the longest i64, is 20 bytes.
        let text = self.to_exact_decimal(20)?;
        if text.contains('.') {
            return None;
        }
        text.parse().ok()
    }
}

/// A nonzero number's exact value as `±0.d₁d₂…dₙ × 10^exponent`, with
/// `d₁` and `dₙ` nonzero, so equal values have equal fields. Built from the
/// lexeme without expanding it: `1e-100663297` costs as much as `1e-1`.
#[derive(PartialEq, Eq)]
struct ExactValue {
    negative: bool,
    digits: Vec<u8>,
    exponent: i128,
}

/// How a lexeme reads for [`same_value`].
#[derive(PartialEq, Eq)]
enum Comparable {
    /// Every zero, whatever its sign or exponent.
    Zero,
    Nonzero(ExactValue),
    /// A nonzero number whose written exponent does not fit an `i64`. No
    /// reader MacDNS ships can hold it, so it equals only its own lexeme.
    OutOfRange,
}

impl RawNumber {
    fn comparable(&self) -> Comparable {
        let lexeme = self.0.as_bytes();
        let negative = lexeme.first() == Some(&b'-');
        let body = if negative { &lexeme[1..] } else { lexeme };
        let mantissa_end = body
            .iter()
            .position(|b| matches!(b, b'e' | b'E'))
            .unwrap_or(body.len());
        let (mantissa, exponent_part) = body.split_at(mantissa_end);
        let int_len = mantissa
            .iter()
            .position(|&b| b == b'.')
            .unwrap_or(mantissa.len());
        let digits: Vec<u8> = mantissa.iter().copied().filter(|&b| b != b'.').collect();
        let Some(first) = digits.iter().position(|&b| b != b'0') else {
            return Comparable::Zero;
        };
        let last = digits.iter().rposition(|&b| b != b'0').unwrap_or(first);
        let Some(written) = exact_exponent(exponent_part) else {
            return Comparable::OutOfRange;
        };
        // The point sits after `int_len` digits, `first` of them leading
        // zeros. Both lengths are bounded by the lexeme, so i128 never wraps.
        let exponent = i128::from(written) + int_len as i128 - first as i128;
        Comparable::Nonzero(ExactValue {
            negative,
            digits: digits[first..=last].to_vec(),
            exponent,
        })
    }
}

/// The value of an `e[+-]digits` suffix, `None` when it does not fit an
/// `i64`. An empty suffix is 0.
fn exact_exponent(part: &[u8]) -> Option<i64> {
    let Some((_, rest)) = part.split_first() else {
        return Some(0);
    };
    let (negative, digits) = match rest.first() {
        Some(b'-') => (true, &rest[1..]),
        Some(b'+') => (false, &rest[1..]),
        _ => (false, rest),
    };
    let mut value: i64 = 0;
    for &digit in digits {
        let digit = i64::from(digit - b'0');
        value = value.checked_mul(10)?;
        value = if negative {
            value.checked_sub(digit)?
        } else {
            value.checked_add(digit)?
        };
    }
    Some(value)
}

/// Whether `a` and `b` are the same JSON value: numbers by exact decimal
/// value (`7.1` equals `7.10000000000000000` and `71e-1`, `2.0000000000000001`
/// does not equal `2`), objects by key regardless of order, `true` never
/// equal to `1`. The equality [`to_canonical_json_text`] stands for, without
/// building any text, so no document is too large to compare. Iterative, so
/// depth never reaches the call stack.
pub fn same_value(a: &RawJsonValue, b: &RawJsonValue) -> bool {
    let mut pending = vec![(a, b)];
    while let Some((a, b)) = pending.pop() {
        match (a, b) {
            (RawJsonValue::Null, RawJsonValue::Null) => {}
            (RawJsonValue::Bool(a), RawJsonValue::Bool(b)) if a == b => {}
            (RawJsonValue::String(a), RawJsonValue::String(b)) if a == b => {}
            (RawJsonValue::Number(a), RawJsonValue::Number(b)) if a == b => {}
            (RawJsonValue::Number(a), RawJsonValue::Number(b)) => {
                match (a.comparable(), b.comparable()) {
                    (Comparable::OutOfRange, _) | (_, Comparable::OutOfRange) => return false,
                    (a, b) if a != b => return false,
                    _ => {}
                }
            }
            (RawJsonValue::Array(a), RawJsonValue::Array(b)) if a.len() == b.len() => {
                pending.extend(a.iter().zip(b));
            }
            (RawJsonValue::Object(a), RawJsonValue::Object(b)) => {
                if !same_members(a.iter(), b.iter(), &mut pending) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

/// Whether two member lists hold the same keys, queueing each pair of values
/// on `pending`. Keys are compared sorted, so a large object costs
/// `n log n`, not `n²`. Each list holds a key at most once.
pub(crate) fn same_members<'a>(
    a: impl Iterator<Item = (&'a str, &'a RawJsonValue)>,
    b: impl Iterator<Item = (&'a str, &'a RawJsonValue)>,
    pending: &mut Vec<(&'a RawJsonValue, &'a RawJsonValue)>,
) -> bool {
    let mut a: Vec<_> = a.collect();
    let mut b: Vec<_> = b.collect();
    if a.len() != b.len() {
        return false;
    }
    a.sort_unstable_by(|x, y| x.0.cmp(y.0));
    b.sort_unstable_by(|x, y| x.0.cmp(y.0));
    for ((key_a, value_a), (key_b, value_b)) in a.into_iter().zip(b) {
        if key_a != key_b {
            return false;
        }
        pending.push((value_a, value_b));
    }
    true
}

/// An integer's decimal text is always a valid RFC 8259 number.
impl From<i64> for RawNumber {
    fn from(value: i64) -> Self {
        Self(value.to_string())
    }
}

/// How an integer member of a `state.json` object reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegerField {
    /// The key is not in the object.
    Absent,
    /// The member is an exact integer inside the field's range.
    Value(i64),
    /// The member is there but is not an exact integer in range: a fraction,
    /// a bool, a string, `null`, a number out of range.
    Invalid,
}

/// `schemaVersion`: an exact integer in `1..=i64::MAX`. A present key with any
/// other value, `null` included, is `Invalid`, as in `ConfigSchemaPolicy`.
pub fn schema_version_field(document: &JsonObject) -> IntegerField {
    integer_field(document, "schemaVersion", 1)
}

/// `configRevision`: an exact integer in `0..=i64::MAX`.
pub fn config_revision_field(document: &JsonObject) -> IntegerField {
    integer_field(document, "configRevision", 0)
}

fn integer_field(document: &JsonObject, key: &str, minimum: i64) -> IntegerField {
    match document.get(key) {
        None => IntegerField::Absent,
        Some(RawJsonValue::Number(number)) => match number.to_exact_i64() {
            Some(value) if value >= minimum => IntegerField::Value(value),
            _ => IntegerField::Invalid,
        },
        Some(_) => IntegerField::Invalid,
    }
}

/// The signed value of an `e[+-]digits` suffix, saturated far outside any
/// length limit. An empty suffix is 0.
fn parse_exponent(part: &[u8]) -> i128 {
    const SATURATED: i128 = i64::MAX as i128;
    let Some((_, rest)) = part.split_first() else {
        return 0;
    };
    let (negative, digits) = match rest.first() {
        Some(b'-') => (true, &rest[1..]),
        Some(b'+') => (false, &rest[1..]),
        _ => (false, rest),
    };
    let mut value: i128 = 0;
    for &digit in digits {
        value = (value * 10 + i128::from(digit - b'0')).min(SATURATED);
    }
    if negative {
        -value
    } else {
        value
    }
}

/// A JSON object in source order, holding the first value of each key.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct JsonObject {
    entries: Vec<(String, RawJsonValue)>,
}

impl JsonObject {
    pub fn get(&self, key: &str) -> Option<&RawJsonValue> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &RawJsonValue)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Replaces the value of `key` in place, or appends the key when absent.
    pub fn set(&mut self, key: &str, value: RawJsonValue) {
        match self.entries.iter_mut().find(|(k, _)| k == key) {
            Some((_, slot)) => *slot = value,
            None => self.entries.push((key.to_owned(), value)),
        }
    }

    /// Removes `key` and returns its value.
    pub fn remove(&mut self, key: &str) -> Option<RawJsonValue> {
        let index = self.entries.iter().position(|(k, _)| k == key)?;
        Some(self.entries.remove(index).1)
    }

    /// Keeps the first entry of every key. Runs once when the object closes,
    /// so parsing stays linear in the number of keys.
    fn from_entries(mut entries: Vec<(String, RawJsonValue)>) -> Self {
        let keep: Vec<bool> = {
            let mut seen = HashSet::with_capacity(entries.len());
            entries
                .iter()
                .map(|(k, _)| seen.insert(k.as_str()))
                .collect()
        };
        if keep.iter().any(|kept| !kept) {
            let mut flags = keep.into_iter();
            entries.retain(|_| flags.next().unwrap_or(false));
        }
        Self { entries }
    }
}

/// Collects entries in order, keeping the first value of each key, as the
/// parser does for duplicate keys. Linear in the number of entries.
impl FromIterator<(String, RawJsonValue)> for JsonObject {
    fn from_iter<I: IntoIterator<Item = (String, RawJsonValue)>>(entries: I) -> Self {
        Self::from_entries(entries.into_iter().collect())
    }
}

/// Why a document was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// A container would open beyond the depth limit.
    DepthExceeded { limit: usize },
    /// The text is not RFC 8259 JSON. `offset` is the byte where parsing stopped.
    Invalid { offset: usize },
}

enum Frame {
    Array(Vec<RawJsonValue>),
    Object {
        entries: Vec<(String, RawJsonValue)>,
        key: String,
    },
}

/// Parses one complete strict RFC 8259 text whose nesting must not exceed
/// `max_depth`.
pub fn parse(text: &str, max_depth: usize) -> Result<RawJsonValue, ParseError> {
    Parser {
        bytes: text.as_bytes(),
        pos: 0,
        allow_trailing_commas: false,
    }
    .run(max_depth)
}

/// The Unicode encoding of a file's bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextEncoding {
    Utf8,
    Utf16Be,
    Utf16Le,
    Utf32Be,
    Utf32Le,
}

/// The encoding of `bytes` and the length of its byte order mark. A BOM wins.
/// Without one, the zero bytes among the first four tell UTF-16 and UTF-32
/// apart (RFC 4627 section 3), and anything else is UTF-8. Inputs of two or
/// three bytes follow the same rule on their first two, as Foundation does.
pub fn detect_encoding(bytes: &[u8]) -> (TextEncoding, usize) {
    use TextEncoding::*;
    // UTF-32LE before UTF-16LE: `FF FE 00 00` starts with the UTF-16LE mark.
    const BOMS: [(&[u8], TextEncoding); 5] = [
        (&[0xEF, 0xBB, 0xBF], Utf8),
        (&[0x00, 0x00, 0xFE, 0xFF], Utf32Be),
        (&[0xFF, 0xFE, 0x00, 0x00], Utf32Le),
        (&[0xFE, 0xFF], Utf16Be),
        (&[0xFF, 0xFE], Utf16Le),
    ];
    if let Some((bom, encoding)) = BOMS.iter().find(|(bom, _)| bytes.starts_with(bom)) {
        return (*encoding, bom.len());
    }
    let encoding = match bytes {
        [0, 0, 0, _, ..] => Utf32Be,
        [_, 0, 0, 0, ..] => Utf32Le,
        [0, _, 0, _, ..] => Utf16Be,
        [_, 0, _, 0, ..] => Utf16Le,
        [_, _, _, _, ..] => Utf8,
        [0, _, ..] => Utf16Be,
        [_, 0, ..] => Utf16Le,
        _ => Utf8,
    };
    (encoding, 0)
}

/// Bytes that are not text in the encoding they were detected as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodingError {
    pub encoding: TextEncoding,
    /// Byte offset in the input, BOM included, of the first bad code unit.
    pub offset: usize,
}

/// The text of a file, without its byte order mark. A U+FEFF after the BOM is
/// content: inside a string it is kept, anywhere else the parser rejects it.
/// Lone surrogates and code points above U+10FFFF are errors in every
/// encoding. UTF-8 without a BOM is borrowed, not copied.
pub fn decode_text(bytes: &[u8]) -> Result<Cow<'_, str>, EncodingError> {
    let (encoding, bom_len) = detect_encoding(bytes);
    let body = &bytes[bom_len..];
    let error = |offset: usize| EncodingError {
        encoding,
        offset: bom_len + offset,
    };
    match encoding {
        TextEncoding::Utf8 => std::str::from_utf8(body)
            .map(Cow::Borrowed)
            .map_err(|e| error(e.valid_up_to())),
        TextEncoding::Utf16Be | TextEncoding::Utf16Le => {
            let big_endian = encoding == TextEncoding::Utf16Be;
            let units = body.chunks(2).map(|unit| match unit {
                [a, b] if big_endian => Some(u16::from_be_bytes([*a, *b])),
                [a, b] => Some(u16::from_le_bytes([*a, *b])),
                _ => None,
            });
            let mut text = String::with_capacity(body.len() / 2);
            let mut offset = 0;
            let mut pending: Option<u16> = None;
            for unit in units {
                let Some(unit) = unit else {
                    return Err(error(offset));
                };
                match (pending.take(), unit) {
                    (None, 0xD800..=0xDBFF) => pending = Some(unit),
                    (None, 0xDC00..=0xDFFF) => return Err(error(offset)),
                    (None, _) => text.push(char::from_u32(u32::from(unit)).ok_or(error(offset))?),
                    (Some(high), 0xDC00..=0xDFFF) => {
                        let scalar = 0x10000
                            + ((u32::from(high) - 0xD800) << 10)
                            + (u32::from(unit) - 0xDC00);
                        text.push(char::from_u32(scalar).ok_or(error(offset - 2))?);
                    }
                    (Some(_), _) => return Err(error(offset - 2)),
                }
                offset += 2;
            }
            if pending.is_some() {
                return Err(error(offset - 2));
            }
            Ok(Cow::Owned(text))
        }
        TextEncoding::Utf32Be | TextEncoding::Utf32Le => {
            let big_endian = encoding == TextEncoding::Utf32Be;
            let mut text = String::with_capacity(body.len() / 4);
            for (index, unit) in body.chunks(4).enumerate() {
                let [a, b, c, d] = *unit else {
                    return Err(error(index * 4));
                };
                let scalar = if big_endian {
                    u32::from_be_bytes([a, b, c, d])
                } else {
                    u32::from_le_bytes([a, b, c, d])
                };
                text.push(char::from_u32(scalar).ok_or(error(index * 4))?);
            }
            Ok(Cow::Owned(text))
        }
    }
}

/// Why a file was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiskParseError {
    Encoding(EncodingError),
    /// The decoded text is not JSON. Offsets count bytes of the text as
    /// UTF-8 after the BOM, not bytes of the file.
    Parse(ParseError),
}

/// Parses the bytes of a configuration file: any encoding [`decode_text`]
/// reads, one trailing comma allowed before `]` or `}`, nesting at most
/// `max_depth`. Everything else is as strict as [`parse`].
pub fn parse_disk(bytes: &[u8], max_depth: usize) -> Result<RawJsonValue, DiskParseError> {
    let text = decode_text(bytes).map_err(DiskParseError::Encoding)?;
    Parser {
        bytes: text.as_bytes(),
        pos: 0,
        allow_trailing_commas: true,
    }
    .run(max_depth)
    .map_err(DiskParseError::Parse)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    allow_trailing_commas: bool,
}

impl Parser<'_> {
    fn run(&mut self, max_depth: usize) -> Result<RawJsonValue, ParseError> {
        let mut stack: Vec<Frame> = Vec::new();
        'value: loop {
            self.skip_ws();
            let mut value = match self.peek() {
                Some(b'{') | Some(b'[') => {
                    if stack.len() >= max_depth {
                        return Err(ParseError::DepthExceeded { limit: max_depth });
                    }
                    let is_object = self.peek() == Some(b'{');
                    self.pos += 1;
                    self.skip_ws();
                    if is_object {
                        if self.peek() == Some(b'}') {
                            self.pos += 1;
                            RawJsonValue::Object(JsonObject::default())
                        } else {
                            let key = self.object_key()?;
                            stack.push(Frame::Object {
                                entries: Vec::new(),
                                key,
                            });
                            continue 'value;
                        }
                    } else if self.peek() == Some(b']') {
                        self.pos += 1;
                        RawJsonValue::Array(Vec::new())
                    } else {
                        stack.push(Frame::Array(Vec::new()));
                        continue 'value;
                    }
                }
                Some(b'"') => RawJsonValue::String(self.string()?),
                Some(b't') => self.literal(b"true", RawJsonValue::Bool(true))?,
                Some(b'f') => self.literal(b"false", RawJsonValue::Bool(false))?,
                Some(b'n') => self.literal(b"null", RawJsonValue::Null)?,
                Some(b'-' | b'0'..=b'9') => RawJsonValue::Number(self.number()?),
                _ => return Err(self.invalid()),
            };

            // Attach the finished value to its parent, closing every container
            // whose last member it was.
            loop {
                self.skip_ws();
                match stack.last_mut() {
                    None => {
                        if self.pos != self.bytes.len() {
                            return Err(self.invalid());
                        }
                        return Ok(value);
                    }
                    Some(Frame::Array(items)) => {
                        items.push(value);
                        if !self.closes_after_member(b']')? {
                            continue 'value;
                        }
                        let Some(Frame::Array(items)) = stack.pop() else {
                            unreachable!("top frame was just matched as an array");
                        };
                        value = RawJsonValue::Array(items);
                    }
                    Some(Frame::Object { entries, key }) => {
                        entries.push((std::mem::take(key), value));
                        if !self.closes_after_member(b'}')? {
                            self.skip_ws();
                            *key = self.object_key()?;
                            continue 'value;
                        }
                        let Some(Frame::Object { entries, .. }) = stack.pop() else {
                            unreachable!("top frame was just matched as an object");
                        };
                        value = RawJsonValue::Object(JsonObject::from_entries(entries));
                    }
                }
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn invalid(&self) -> ParseError {
        ParseError::Invalid { offset: self.pos }
    }

    /// After a member: consumes `,` and answers `false` when another member
    /// follows, or consumes `close` and answers `true`. In disk mode a comma
    /// directly before `close` is consumed with it.
    fn closes_after_member(&mut self, close: u8) -> Result<bool, ParseError> {
        match self.peek() {
            Some(b',') => {
                self.pos += 1;
                if self.allow_trailing_commas {
                    self.skip_ws();
                    if self.peek() == Some(close) {
                        self.pos += 1;
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Some(byte) if byte == close => {
                self.pos += 1;
                Ok(true)
            }
            _ => Err(self.invalid()),
        }
    }

    fn skip_ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.peek() {
            self.pos += 1;
        }
    }

    /// Reads `"key"` and the `:` after it, leaving the cursor on the value.
    fn object_key(&mut self) -> Result<String, ParseError> {
        if self.peek() != Some(b'"') {
            return Err(self.invalid());
        }
        let key = self.string()?;
        self.skip_ws();
        if self.peek() != Some(b':') {
            return Err(self.invalid());
        }
        self.pos += 1;
        Ok(key)
    }

    fn literal(&mut self, word: &[u8], value: RawJsonValue) -> Result<RawJsonValue, ParseError> {
        if self.bytes[self.pos..].starts_with(word) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(self.invalid())
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        self.pos - start
    }

    fn number(&mut self) -> Result<RawNumber, ParseError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(self.invalid()),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if self.digits() == 0 {
                return Err(self.invalid());
            }
        }
        if let Some(b'e' | b'E') = self.peek() {
            self.pos += 1;
            if let Some(b'+' | b'-') = self.peek() {
                self.pos += 1;
            }
            if self.digits() == 0 {
                return Err(self.invalid());
            }
        }
        // The lexeme is ASCII by construction.
        let lexeme =
            std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| self.invalid())?;
        Ok(RawNumber(lexeme.to_owned()))
    }

    /// Reads a string literal starting at its opening quote.
    fn string(&mut self) -> Result<String, ParseError> {
        self.pos += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let run_start = self.pos;
            while let Some(byte) = self.peek() {
                if byte == b'"' || byte == b'\\' || byte < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            // Bytes in the run are whole UTF-8 sequences: the input is a `&str`
            // and the run stops only at ASCII bytes.
            out.extend_from_slice(&self.bytes[run_start..self.pos]);
            match self.peek() {
                Some(b'"') => {
                    self.pos += 1;
                    return String::from_utf8(out).map_err(|_| self.invalid());
                }
                Some(b'\\') => {
                    self.pos += 1;
                    let escaped = match self.peek() {
                        Some(b'u') => {
                            self.pos += 1;
                            self.unicode_escape()?
                        }
                        Some(simple) => {
                            let decoded = match simple {
                                b'"' => '"',
                                b'\\' => '\\',
                                b'/' => '/',
                                b'b' => '\u{0008}',
                                b'f' => '\u{000C}',
                                b'n' => '\n',
                                b'r' => '\r',
                                b't' => '\t',
                                _ => return Err(self.invalid()),
                            };
                            self.pos += 1;
                            decoded
                        }
                        None => return Err(self.invalid()),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(escaped.encode_utf8(&mut buf).as_bytes());
                }
                // Unescaped control character or end of input.
                _ => return Err(self.invalid()),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, ParseError> {
        let digits = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| self.invalid())?;
        let mut value = 0u32;
        for &digit in digits {
            let nibble = match digit {
                b'0'..=b'9' => digit - b'0',
                b'a'..=b'f' => digit - b'a' + 10,
                b'A'..=b'F' => digit - b'A' + 10,
                _ => return Err(self.invalid()),
            };
            value = (value << 4) | u32::from(nibble);
        }
        self.pos += 4;
        Ok(value)
    }

    /// Decodes the digits after `\u`, joining a surrogate pair. A lone
    /// surrogate has no Unicode scalar value and is rejected.
    fn unicode_escape(&mut self) -> Result<char, ParseError> {
        let first = self.hex4()?;
        let scalar = match first {
            0xD800..=0xDBFF => {
                if !self.bytes[self.pos..].starts_with(b"\\u") {
                    return Err(self.invalid());
                }
                self.pos += 2;
                let second = self.hex4()?;
                if !(0xDC00..=0xDFFF).contains(&second) {
                    return Err(self.invalid());
                }
                0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
            }
            0xDC00..=0xDFFF => return Err(self.invalid()),
            other => other,
        };
        char::from_u32(scalar).ok_or_else(|| self.invalid())
    }
}

/// Writes `value` as compact JSON, objects in source order and numbers as
/// [`RawNumber::to_exact_decimal`]. `None` when the text would be longer than
/// `max_bytes`: normalizing exponents can make a document far larger than its
/// source, so callers bound the output instead of the input alone.
///
/// Iterative like the parser, so depth never reaches the call stack.
pub fn to_json_text(value: &RawJsonValue, max_bytes: usize) -> Option<String> {
    write_json(value, max_bytes, Layout::Compact)
}

/// The canonical form two documents are compared in (`revision_canonical_payload`,
/// `canonical_document_b64`): [`to_json_text`] with every object's keys in
/// byte order. Equal values give equal text, so `{"a":7.1,"b":1e16}` and
/// `{"b":10000000000000000,"a":7.10000000000000000}` match while
/// `2.0000000000000001` and `2` do not.
pub fn to_canonical_json_text(value: &RawJsonValue, max_bytes: usize) -> Option<String> {
    write_json(value, max_bytes, Layout::Canonical)
}

/// The layout every MacDNS build writes `state.json` in, the one of
/// `JSONSerialization` with `.prettyPrinted` and `.sortedKeys`: two spaces per
/// level, `"key" : value`, an empty container as its brackets around a blank
/// line, no newline at the end. Keys are in byte order, which is Foundation's
/// order for every key MacDNS writes. Slashes are not escaped. Every number is
/// its source lexeme, so a value read from the file is written back as the
/// file spelled it (`100000000000000000e127` stays 22 bytes, not the 145 of
/// its exact decimal). A writer that wants its own spelling for a value it
/// sets runs [`normalize_numbers`] on that value first. The layout is for
/// people reading the file, readers depend only on the value.
pub fn to_pretty_json_text(value: &RawJsonValue, max_bytes: usize) -> Option<String> {
    write_json(value, max_bytes, Layout::Pretty)
}

/// Replaces every number in `value` with its exact decimal
/// ([`RawNumber::to_exact_decimal`]), the spelling a writer gives the values
/// it sets. `false`, with `value` partly rewritten, when the decimals would
/// take more than `max_total_bytes` together: a 16-byte `1e9999999` is ten
/// million digits, so the bound is on the output, not on the input.
pub fn normalize_numbers(value: &mut RawJsonValue, max_total_bytes: usize) -> bool {
    let mut remaining = max_total_bytes;
    let mut pending = vec![value];
    while let Some(node) = pending.pop() {
        match node {
            RawJsonValue::Number(number) => {
                let Some(exact) = number.to_exact_decimal(remaining) else {
                    return false;
                };
                remaining -= exact.len();
                number.0 = exact;
            }
            RawJsonValue::Array(items) => pending.extend(items.iter_mut()),
            RawJsonValue::Object(object) => {
                pending.extend(object.entries.iter_mut().map(|(_, item)| item));
            }
            RawJsonValue::Null | RawJsonValue::Bool(_) | RawJsonValue::String(_) => {}
        }
    }
    true
}

/// [`to_json_text`] with every number as its source lexeme instead of its
/// exact decimal, keys in byte order when `sorted`. The value is the same and
/// the text never grows past the source: `100000000000000000e127` stays 22
/// bytes where its exact decimal takes 145. For documents another reader
/// decodes as values (`ui_document_b64`, `canonical_document_b64`, the
/// `document_b64` of `normalize_full_config` and `strip_blocklist`), where
/// the spelling of a number carries nothing.
pub fn to_lexeme_json_text(value: &RawJsonValue, max_bytes: usize, sorted: bool) -> Option<String> {
    let layout = if sorted {
        Layout::LexemeSorted
    } else {
        Layout::Lexeme
    };
    write_json(value, max_bytes, layout)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Layout {
    Compact,
    Canonical,
    Pretty,
    Lexeme,
    LexemeSorted,
}

fn write_json(value: &RawJsonValue, max_bytes: usize, layout: Layout) -> Option<String> {
    enum Frame<'a> {
        Array(std::slice::Iter<'a, RawJsonValue>, bool),
        Object(std::vec::IntoIter<&'a (String, RawJsonValue)>, bool),
    }

    let pretty = layout == Layout::Pretty;
    let mut out = BoundedText {
        text: String::new(),
        max_bytes,
    };
    let mut stack: Vec<Frame<'_>> = Vec::new();
    let mut next = Some(value);
    loop {
        if let Some(node) = next.take() {
            match node {
                RawJsonValue::Null => out.push("null")?,
                RawJsonValue::Bool(true) => out.push("true")?,
                RawJsonValue::Bool(false) => out.push("false")?,
                RawJsonValue::Number(number) => {
                    if matches!(
                        layout,
                        Layout::Lexeme | Layout::LexemeSorted | Layout::Pretty
                    ) {
                        out.push(number.as_str())?;
                    } else {
                        let remaining = out.max_bytes - out.text.len();
                        out.push(&number.to_exact_decimal(remaining)?)?;
                    }
                }
                RawJsonValue::String(text) => out.string(text)?,
                RawJsonValue::Array(items) => {
                    out.push("[")?;
                    stack.push(Frame::Array(items.iter(), true));
                }
                RawJsonValue::Object(object) => {
                    out.push("{")?;
                    let mut entries: Vec<&(String, RawJsonValue)> = object.entries.iter().collect();
                    if !matches!(layout, Layout::Compact | Layout::Lexeme) {
                        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                    }
                    stack.push(Frame::Object(entries.into_iter(), true));
                }
            }
        }
        let depth = stack.len();
        let Some(frame) = stack.last_mut() else {
            return Some(out.text);
        };
        let (item, first, close) = match frame {
            Frame::Array(items, first) => (items.next().map(|item| (None, item)), first, "]"),
            Frame::Object(entries, first) => (
                entries.next().map(|(key, item)| (Some(key), item)),
                first,
                "}",
            ),
        };
        match item {
            Some((key, item)) => {
                if !std::mem::replace(first, false) {
                    out.push(",")?;
                }
                if pretty {
                    out.newline(depth)?;
                }
                if let Some(key) = key {
                    out.string(key)?;
                    out.push(if pretty { " : " } else { ":" })?;
                }
                next = Some(item);
            }
            None => {
                if pretty {
                    // Foundation leaves a blank line inside an empty container.
                    if *first {
                        out.push("\n")?;
                    }
                    out.newline(depth - 1)?;
                }
                out.push(close)?;
                stack.pop();
            }
        }
    }
}

struct BoundedText {
    text: String,
    max_bytes: usize,
}

impl BoundedText {
    fn newline(&mut self, level: usize) -> Option<()> {
        self.push("\n")?;
        for _ in 0..level {
            self.push("  ")?;
        }
        Some(())
    }

    fn push(&mut self, piece: &str) -> Option<()> {
        if piece.len() > self.max_bytes - self.text.len() {
            return None;
        }
        self.text.push_str(piece);
        Some(())
    }

    /// Escapes `"`, `\` and the control characters RFC 8259 requires. Every
    /// other character is written as UTF-8.
    fn string(&mut self, text: &str) -> Option<()> {
        self.push("\"")?;
        let mut run_start = 0;
        for (index, ch) in text.char_indices() {
            let escaped = match ch {
                '"' => "\\\"",
                '\\' => "\\\\",
                '\n' => "\\n",
                '\r' => "\\r",
                '\t' => "\\t",
                '\u{8}' => "\\b",
                '\u{c}' => "\\f",
                ch if ch < '\u{20}' => "",
                _ => continue,
            };
            self.push(&text[run_start..index])?;
            if escaped.is_empty() {
                self.push(&format!("\\u{:04x}", ch as u32))?;
            } else {
                self.push(escaped)?;
            }
            run_start = index + ch.len_utf8();
        }
        self.push(&text[run_start..])?;
        self.push("\"")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested_arrays(depth: usize) -> String {
        format!("{}{}", "[".repeat(depth), "]".repeat(depth))
    }

    fn number(lexeme: &str) -> RawJsonValue {
        RawJsonValue::Number(RawNumber(lexeme.to_owned()))
    }

    #[test]
    fn parses_scalars_and_keeps_number_lexemes() {
        assert_eq!(parse("null", 4), Ok(RawJsonValue::Null));
        assert_eq!(parse(" true ", 4), Ok(RawJsonValue::Bool(true)));
        assert_eq!(parse("false", 4), Ok(RawJsonValue::Bool(false)));
        for lexeme in [
            "0",
            "-0",
            "7.10000000000000000",
            "1e16",
            "100000000000000000e127",
            "-1.5E-7",
        ] {
            assert_eq!(parse(lexeme, 4), Ok(number(lexeme)), "{lexeme}");
        }
    }

    #[test]
    fn parses_nested_containers_in_source_order() {
        let value = parse(r#"{"b":[1,{"c":null}],"a":"x"}"#, 8).expect("valid document");
        let object = value.as_object().expect("object");
        let keys: Vec<&str> = object.iter().map(|(k, _)| k).collect();
        assert_eq!(keys, ["b", "a"]);
        assert_eq!(object.get("a").and_then(RawJsonValue::as_str), Some("x"));
        let RawJsonValue::Array(items) = object.get("b").expect("b") else {
            panic!("b must be an array");
        };
        assert_eq!(items[0], number("1"));
        assert_eq!(
            items[1].as_object().and_then(|o| o.get("c")),
            Some(&RawJsonValue::Null)
        );
    }

    #[test]
    fn first_occurrence_of_a_repeated_key_wins() {
        let value =
            parse(r#"{"op":"first","x":1,"op":"second","op":"third"}"#, 4).expect("valid document");
        let object = value.as_object().expect("object");
        assert_eq!(object.len(), 2);
        assert_eq!(
            object.get("op").and_then(RawJsonValue::as_str),
            Some("first")
        );
    }

    #[test]
    fn depth_counts_open_containers() {
        assert_eq!(parse("1", 0), Ok(number("1")));
        assert_eq!(parse("[]", 0), Err(ParseError::DepthExceeded { limit: 0 }));
        assert!(parse("[]", 1).is_ok());
        assert!(parse(r#"{"a":[1]}"#, 2).is_ok());
        assert_eq!(
            parse(r#"{"a":[1]}"#, 1),
            Err(ParseError::DepthExceeded { limit: 1 })
        );
    }

    #[test]
    fn max_json_depth_accepts_512_and_rejects_513() {
        assert!(parse(&nested_arrays(MAX_JSON_DEPTH), MAX_JSON_DEPTH).is_ok());
        assert_eq!(
            parse(&nested_arrays(MAX_JSON_DEPTH + 1), MAX_JSON_DEPTH),
            Err(ParseError::DepthExceeded {
                limit: MAX_JSON_DEPTH
            })
        );
        let objects = format!(
            "{}1{}",
            r#"{"k":"#.repeat(MAX_JSON_DEPTH),
            "}".repeat(MAX_JSON_DEPTH)
        );
        assert!(parse(&objects, MAX_JSON_DEPTH).is_ok());
    }

    #[test]
    fn deep_input_never_recurses_on_the_call_stack() {
        // A recursive descent parser overflows a 64 KiB thread stack long
        // before 200 000 levels. The limit stops this one at 513 without
        // building the tree.
        let handle = std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(|| parse(&nested_arrays(200_000), MAX_JSON_DEPTH))
            .expect("spawn");
        let result = handle.join().expect("parser must not overflow the stack");
        assert_eq!(
            result,
            Err(ParseError::DepthExceeded {
                limit: MAX_JSON_DEPTH
            })
        );
    }

    #[test]
    fn decodes_escapes_and_surrogate_pairs() {
        let value = parse(r#""\"\\\/\b\f\n\r\té😀\u0000""#, 1).expect("valid string");
        assert_eq!(value.as_str(), Some("\"\\/\u{8}\u{c}\n\r\té\u{1F600}\u{0}"));
        assert_eq!(
            parse("\"é😀\"", 1).expect("raw UTF-8").as_str(),
            Some("é😀")
        );
    }

    #[test]
    fn rejects_what_rfc_8259_does_not_allow() {
        let cases = [
            ("", 0),
            ("   ", 3),
            ("[1,]", 3),
            (r#"{"a":1,}"#, 7),
            ("01", 1),
            ("1.", 2),
            (".5", 0),
            ("1e", 2),
            ("+1", 0),
            ("NaN", 0),
            ("tru", 0),
            ("[1 2]", 3),
            (r#"{"a" 1}"#, 5),
            (r#"{a:1}"#, 1),
            ("\"\u{1}\"", 1),
            ("\"unterminated", 13),
            (r#""\x""#, 2),
            (r#""\uD800""#, 7),
            (r#""\uDC00""#, 7),
            (r#""\uD800A""#, 7),
            (r#""\uD800\u0041""#, 13),
            (r#""\u12G4""#, 3),
            ("\u{FEFF}{}", 0),
            ("{} {}", 3),
            ("/* c */ {}", 0),
        ];
        for (text, offset) in cases {
            assert_eq!(
                parse(text, 8),
                Err(ParseError::Invalid { offset }),
                "{text:?}"
            );
        }
    }

    fn exact(lexeme: &str) -> Option<String> {
        RawNumber(lexeme.to_owned()).to_exact_decimal(usize::MAX)
    }

    #[test]
    fn exact_decimal_follows_decision_6() {
        let cases = [
            ("7", "7"),
            ("7.0", "7"),
            ("1e16", "10000000000000000"),
            ("1E+16", "10000000000000000"),
            ("1.200", "1.2"),
            ("7.1", "7.1"),
            ("7.10000000000000000", "7.1"),
            ("2.0000000000000001", "2.0000000000000001"),
            ("2.0000000000000004", "2.0000000000000004"),
            ("92233720368547758e2", "9223372036854775800"),
            ("0.092233720368547758e20", "9223372036854775800"),
            ("9223372036854775807.0", "9223372036854775807"),
            ("0", "0"),
            ("-0", "0"),
            ("-0.0e-5", "0"),
            ("0e99999999999999999999999", "0"),
            ("-1.5E-7", "-0.00000015"),
            ("1e-7", "0.0000001"),
            ("123.456e1", "1234.56"),
            ("123.456e-3", "0.123456"),
            ("100e-2", "1"),
            ("-120e-1", "-12"),
            (
                "12345678901234567890123456789012345678901234567890",
                "12345678901234567890123456789012345678901234567890",
            ),
        ];
        for (lexeme, expected) in cases {
            assert_eq!(exact(lexeme).as_deref(), Some(expected), "{lexeme}");
        }
        assert_eq!(
            exact("100000000000000000e127"),
            Some(format!("1{}", "0".repeat(144)))
        );
    }

    #[test]
    fn exact_decimal_length_is_bounded_before_building() {
        let number = RawNumber("1e999999999999".to_owned());
        assert_eq!(number.to_exact_decimal(1 << 20), None);
        let number = RawNumber("1e-999999999999".to_owned());
        assert_eq!(number.to_exact_decimal(1 << 20), None);
        let number = RawNumber("-1e3".to_owned());
        assert_eq!(number.to_exact_decimal(5).as_deref(), Some("-1000"));
        assert_eq!(number.to_exact_decimal(4), None);
        assert_eq!(RawNumber("0".to_owned()).to_exact_decimal(0), None);
    }

    #[test]
    fn writer_round_trips_through_the_parser() {
        let source =
            r#"{"b":[1.50,{"c":null,"d":true}],"a":"q\"\\\n\u0001é😀","e":false,"f":[],"g":{}}"#;
        let value = parse(source, 8).expect("valid");
        let text = to_json_text(&value, usize::MAX).expect("unbounded");
        assert_eq!(
            text,
            "{\"b\":[1.5,{\"c\":null,\"d\":true}],\"a\":\"q\\\"\\\\\\n\\u0001é😀\",\"e\":false,\"f\":[],\"g\":{}}"
        );
        let reparsed = parse(&text, 8).expect("writer output is JSON");
        let serde: serde_json::Value = serde_json::from_str(&text).expect("serde reads it");
        assert_eq!(serde["a"], serde_json::json!("q\"\\\n\u{1}é😀"));
        assert_eq!(
            to_json_text(&reparsed, usize::MAX).as_deref(),
            Some(text.as_str())
        );
    }

    #[test]
    fn writer_respects_its_byte_limit() {
        let value = parse(r#"{"k":[1e3]}"#, 4).expect("valid");
        let text = to_json_text(&value, usize::MAX).expect("unbounded");
        assert_eq!(text, r#"{"k":[1000]}"#);
        assert_eq!(
            to_json_text(&value, text.len()).as_deref(),
            Some(text.as_str())
        );
        assert_eq!(to_json_text(&value, text.len() - 1), None);
        let huge = parse("[1e999999999999]", 4).expect("valid");
        assert_eq!(to_json_text(&huge, 1 << 20), None);
    }

    #[test]
    fn writer_handles_max_depth_without_recursion() {
        let deep = parse(&nested_arrays(MAX_JSON_DEPTH), MAX_JSON_DEPTH).expect("valid");
        // The value is dropped on this thread: only the writer runs on the
        // small stack.
        let text = std::thread::scope(|scope| {
            std::thread::Builder::new()
                .stack_size(64 * 1024)
                .spawn_scoped(scope, || to_json_text(&deep, usize::MAX))
                .expect("spawn")
                .join()
                .expect("writer must not overflow the stack")
        });
        assert_eq!(text, Some(nested_arrays(MAX_JSON_DEPTH)));
    }

    // ---- disk mode ----------------------------------------------------------

    const ALL_ENCODINGS: [TextEncoding; 5] = [
        TextEncoding::Utf8,
        TextEncoding::Utf16Be,
        TextEncoding::Utf16Le,
        TextEncoding::Utf32Be,
        TextEncoding::Utf32Le,
    ];

    fn encode(text: &str, encoding: TextEncoding, with_bom: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let chars = if with_bom {
            std::iter::once('\u{FEFF}')
                .chain(text.chars())
                .collect::<Vec<_>>()
        } else {
            text.chars().collect()
        };
        for ch in chars {
            match encoding {
                TextEncoding::Utf8 => {
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                TextEncoding::Utf16Be | TextEncoding::Utf16Le => {
                    let mut buf = [0u16; 2];
                    for unit in ch.encode_utf16(&mut buf) {
                        out.extend_from_slice(&if encoding == TextEncoding::Utf16Be {
                            unit.to_be_bytes()
                        } else {
                            unit.to_le_bytes()
                        });
                    }
                }
                TextEncoding::Utf32Be => out.extend_from_slice(&(ch as u32).to_be_bytes()),
                TextEncoding::Utf32Le => out.extend_from_slice(&(ch as u32).to_le_bytes()),
            }
        }
        out
    }

    #[test]
    fn disk_reads_every_encoding_with_and_without_a_bom() {
        let text = r#"{"schemaVersion":2,"k":["é😀",1e310],"z":null}"#;
        let expected = parse(text, 8).expect("valid");
        for encoding in ALL_ENCODINGS {
            for with_bom in [false, true] {
                let bytes = encode(text, encoding, with_bom);
                let bom_len = if !with_bom {
                    0
                } else {
                    match encoding {
                        TextEncoding::Utf8 => 3,
                        TextEncoding::Utf16Be | TextEncoding::Utf16Le => 2,
                        _ => 4,
                    }
                };
                assert_eq!(
                    detect_encoding(&bytes),
                    (encoding, bom_len),
                    "{encoding:?} bom={with_bom}"
                );
                assert_eq!(
                    parse_disk(&bytes, 8).as_ref(),
                    Ok(&expected),
                    "{encoding:?} bom={with_bom}"
                );
            }
        }
    }

    #[test]
    fn encoding_detection_follows_rfc_4627_patterns() {
        use TextEncoding::*;
        let cases: [(&[u8], (TextEncoding, usize)); 15] = [
            (&[0xEF, 0xBB, 0xBF, b'1'], (Utf8, 3)),
            (&[0x00, 0x00, 0xFE, 0xFF], (Utf32Be, 4)),
            (&[0xFF, 0xFE, 0x00, 0x00], (Utf32Le, 4)),
            (&[0xFE, 0xFF, 0x00, b'1'], (Utf16Be, 2)),
            (&[0xFF, 0xFE, b'1', 0x00], (Utf16Le, 2)),
            (&[0x00, 0x00, 0x00, b'1'], (Utf32Be, 0)),
            (&[b'1', 0x00, 0x00, 0x00], (Utf32Le, 0)),
            (&[0x00, b'[', 0x00, b'1'], (Utf16Be, 0)),
            (&[b'[', 0x00, b'1', 0x00], (Utf16Le, 0)),
            (b"[1,2]", (Utf8, 0)),
            (&[0x00, b'1'], (Utf16Be, 0)),
            (&[b'1', 0x00], (Utf16Le, 0)),
            (b"12", (Utf8, 0)),
            (b"1", (Utf8, 0)),
            (b"", (Utf8, 0)),
        ];
        for (bytes, expected) in cases {
            assert_eq!(detect_encoding(bytes), expected, "{bytes:02x?}");
        }
        assert_eq!(parse_disk(&[0x00, b'1'], 1), Ok(number("1")));
        assert_eq!(parse_disk(&[b'1', 0x00], 1), Ok(number("1")));
        assert_eq!(parse_disk(b"12", 1), Ok(number("12")));
    }

    #[test]
    fn disk_rejects_bytes_that_are_not_text_in_their_encoding() {
        use TextEncoding::*;
        let cases: [(&[u8], TextEncoding, usize); 9] = [
            // UTF-16LE: odd length, lone low surrogate, unpaired high surrogate.
            (&[b'1', 0x00, b'2'], Utf16Le, 2),
            (&[b'"', 0, b'a', 0, 0x00, 0xDC, b'"', 0], Utf16Le, 4),
            (&[b'"', 0, b'a', 0, 0x00, 0xD8, b'"', 0], Utf16Le, 4),
            (&[0xFE, 0xFF, 0x00, b'"', 0xD8, 0x00], Utf16Be, 4),
            // UTF-32: truncated unit, surrogate, beyond U+10FFFF.
            (&[0x00, 0x00, 0x00, b'1', 0x00], Utf32Be, 4),
            (
                &[b'"', 0, 0, 0, 0x00, 0xD8, 0, 0, b'"', 0, 0, 0],
                Utf32Le,
                4,
            ),
            (&[0, 0, 0, b'"', 0x00, 0x11, 0x00, 0x00], Utf32Be, 4),
            // UTF-8, with and without a BOM.
            (b"\"\xff\"", Utf8, 1),
            (b"\xEF\xBB\xBF\"\xed\xa0\x80\"", Utf8, 4),
        ];
        for (bytes, encoding, offset) in cases {
            assert_eq!(
                parse_disk(bytes, 4),
                Err(DiskParseError::Encoding(EncodingError { encoding, offset })),
                "{bytes:02x?}"
            );
        }
    }

    #[test]
    fn only_a_file_level_bom_is_an_encoding_marker() {
        // Starts with two ASCII characters, so detection without a BOM works.
        let inside = "[\"\u{FEFF}value\"]";
        let expected = RawJsonValue::Array(vec![RawJsonValue::String("\u{FEFF}value".into())]);
        for encoding in ALL_ENCODINGS {
            for with_bom in [false, true] {
                let parsed = parse_disk(&encode(inside, encoding, with_bom), 1)
                    .unwrap_or_else(|e| panic!("{encoding:?} bom={with_bom}: {e:?}"));
                assert_eq!(parsed, expected, "{encoding:?} bom={with_bom}");
            }
            // A second U+FEFF after the BOM is content outside any string.
            assert_eq!(
                parse_disk(&encode("\u{FEFF}{}", encoding, true), 1),
                Err(DiskParseError::Parse(ParseError::Invalid { offset: 0 })),
                "{encoding:?}"
            );
        }
        assert_eq!(
            parse_disk(br#""\uFEFFx""#, 1).expect("escaped").as_str(),
            Some("\u{FEFF}x")
        );
    }

    #[test]
    fn disk_accepts_one_trailing_comma_and_nothing_else_extra() {
        for text in [
            r#"{"schemaVersion":2,}"#,
            "[1,]",
            "[1 ,\n ]",
            r#"{"a":[1,{"b":2,},],}"#,
        ] {
            let disk = parse_disk(text.as_bytes(), 8).unwrap_or_else(|e| panic!("{text}: {e:?}"));
            let strict_text = text
                .replace(",}", "}")
                .replace(",]", "]")
                .replace(" ,\n ]", "]");
            assert_eq!(Ok(disk), parse(&strict_text, 8), "{text}");
            assert!(
                parse(text, 8).is_err(),
                "strict mode must still reject {text}"
            );
        }
        let schema = parse_disk(br#"{"schemaVersion":2,}"#, 8).expect("valid");
        assert_eq!(
            schema_version_field(schema.as_object().expect("object")),
            IntegerField::Value(2)
        );
        for (text, offset) in [
            ("[,]", 1),
            ("{,}", 1),
            ("[1,,]", 3),
            (r#"{"a":1,,}"#, 7),
            ("[1,]]", 4),
            ("[1]/* c */", 3),
            ("// c\n{}", 0),
            ("{} {}", 3),
        ] {
            assert_eq!(
                parse_disk(text.as_bytes(), 8),
                Err(DiskParseError::Parse(ParseError::Invalid { offset })),
                "{text}"
            );
        }
    }

    #[test]
    fn disk_depth_limit_and_iteration_match_the_strict_parser() {
        for encoding in [TextEncoding::Utf8, TextEncoding::Utf16Le] {
            let ok = encode(&nested_arrays(MAX_JSON_DEPTH), encoding, true);
            assert!(parse_disk(&ok, MAX_JSON_DEPTH).is_ok());
            let deep = encode(&nested_arrays(MAX_JSON_DEPTH + 1), encoding, true);
            assert_eq!(
                parse_disk(&deep, MAX_JSON_DEPTH),
                Err(DiskParseError::Parse(ParseError::DepthExceeded {
                    limit: MAX_JSON_DEPTH
                }))
            );
        }
        let handle = std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(|| parse_disk(nested_arrays(200_000).as_bytes(), MAX_JSON_DEPTH))
            .expect("spawn");
        assert_eq!(
            handle
                .join()
                .expect("disk parser must not overflow the stack"),
            Err(DiskParseError::Parse(ParseError::DepthExceeded {
                limit: MAX_JSON_DEPTH
            }))
        );
    }

    #[test]
    fn disk_keeps_the_first_key_and_every_digit() {
        let digits = "123456789012345678901234567890123456789012345678901234567890";
        let text = format!(
            r#"{{"isEnabled":true,"isEnabled":false,"u":{digits},"v":-{digits}.5000,"w":1e310}}"#
        );
        let bytes = encode(&text, TextEncoding::Utf16Be, false);
        let value = parse_disk(&bytes, 4).expect("valid");
        let object = value.as_object().expect("object");
        assert_eq!(object.len(), 4);
        assert_eq!(object.get("isEnabled"), Some(&RawJsonValue::Bool(true)));
        let RawJsonValue::Number(u) = object.get("u").expect("u") else {
            panic!("u is a number");
        };
        assert_eq!(u.as_str(), digits);
        assert_eq!(
            to_json_text(&value, usize::MAX).expect("unbounded"),
            format!(
                r#"{{"isEnabled":true,"u":{digits},"v":-{digits}.5,"w":1{}}}"#,
                "0".repeat(310)
            )
        );
    }

    // ---- exact integers -----------------------------------------------------

    #[test]
    fn exact_i64_reads_any_spelling_of_an_integer() {
        let cases = [
            ("2", Some(2)),
            ("2.0", Some(2)),
            ("2e0", Some(2)),
            ("2E+0", Some(2)),
            ("-0", Some(0)),
            ("-0.0e5", Some(0)),
            ("-7", Some(-7)),
            ("9223372036854775807", Some(i64::MAX)),
            ("9223372036854775807.0", Some(i64::MAX)),
            ("92233720368547758e2", Some(9_223_372_036_854_775_800)),
            ("0.092233720368547758e20", Some(9_223_372_036_854_775_800)),
            ("-9223372036854775808", Some(i64::MIN)),
            ("9223372036854775808", None),
            ("-9223372036854775809", None),
            ("1e19", None),
            ("1e999999999999", None),
            ("1.5", None),
            ("2.0000000000000001", None),
            ("2.0000000000000004", None),
            ("1e-1", None),
            ("1e-999999999999", None),
        ];
        for (lexeme, expected) in cases {
            assert_eq!(
                RawNumber(lexeme.to_owned()).to_exact_i64(),
                expected,
                "{lexeme}"
            );
        }
    }

    fn field(text: &str, reader: fn(&JsonObject) -> IntegerField) -> IntegerField {
        let value = parse_disk(text.as_bytes(), 4).unwrap_or_else(|e| panic!("{text}: {e:?}"));
        reader(value.as_object().expect("object"))
    }

    #[test]
    fn schema_version_is_an_exact_integer_from_one() {
        use IntegerField::*;
        let cases = [
            ("{}", Absent),
            (r#"{"schemaVersion":1}"#, Value(1)),
            (r#"{"schemaVersion":2}"#, Value(2)),
            (r#"{"schemaVersion":2.0}"#, Value(2)),
            (r#"{"schemaVersion":2e0}"#, Value(2)),
            (r#"{"schemaVersion":2,}"#, Value(2)),
            (
                r#"{"schemaVersion":9223372036854775807.0}"#,
                Value(i64::MAX),
            ),
            (
                r#"{"schemaVersion":92233720368547758e2}"#,
                Value(9_223_372_036_854_775_800),
            ),
            (
                r#"{"schemaVersion":0.092233720368547758e20}"#,
                Value(9_223_372_036_854_775_800),
            ),
            (r#"{"schemaVersion":2,"schemaVersion":"x"}"#, Value(2)),
            (r#"{"schemaVersion":1.5}"#, Invalid),
            (r#"{"schemaVersion":2.0000000000000001}"#, Invalid),
            (r#"{"schemaVersion":0}"#, Invalid),
            (r#"{"schemaVersion":-1}"#, Invalid),
            (r#"{"schemaVersion":9223372036854775808}"#, Invalid),
            (r#"{"schemaVersion":true}"#, Invalid),
            (r#"{"schemaVersion":"2"}"#, Invalid),
            (r#"{"schemaVersion":null}"#, Invalid),
            (r#"{"schemaVersion":[2]}"#, Invalid),
        ];
        for (text, expected) in cases {
            assert_eq!(field(text, schema_version_field), expected, "{text}");
        }
    }

    #[test]
    fn config_revision_is_an_exact_integer_from_zero() {
        use IntegerField::*;
        let cases = [
            ("{}", Absent),
            (r#"{"configRevision":0}"#, Value(0)),
            (r#"{"configRevision":-0}"#, Value(0)),
            (r#"{"configRevision":7}"#, Value(7)),
            (r#"{"configRevision":7.0}"#, Value(7)),
            (r#"{"configRevision":1e15}"#, Value(1_000_000_000_000_000)),
            (r#"{"configRevision":1e16}"#, Value(10_000_000_000_000_000)),
            (
                r#"{"configRevision":9223372036854775806}"#,
                Value(i64::MAX - 1),
            ),
            (r#"{"configRevision":9223372036854775807}"#, Value(i64::MAX)),
            (r#"{"configRevision":1.5}"#, Invalid),
            (r#"{"configRevision":2.0000000000000004}"#, Invalid),
            (r#"{"configRevision":2.0000000000000001}"#, Invalid),
            (r#"{"configRevision":-1}"#, Invalid),
            (r#"{"configRevision":9223372036854775808}"#, Invalid),
            (r#"{"configRevision":false}"#, Invalid),
            (r#"{"configRevision":"3"}"#, Invalid),
            (r#"{"configRevision":null}"#, Invalid),
        ];
        for (text, expected) in cases {
            assert_eq!(field(text, config_revision_field), expected, "{text}");
        }
    }

    // ---- canonical text -----------------------------------------------------

    fn canonical(text: &str) -> String {
        let value = parse_disk(text.as_bytes(), 8).unwrap_or_else(|e| panic!("{text}: {e:?}"));
        to_canonical_json_text(&value, usize::MAX).expect("unbounded")
    }

    #[test]
    fn canonical_text_sorts_keys_and_normalizes_numbers() {
        assert_eq!(
            canonical(r#"{"b":{"z":7.0,"a":1e16},"a":[1.200,{"y":0,"x":-0.0}],"é":1,"Z":2}"#),
            r#"{"Z":2,"a":[1.2,{"x":0,"y":0}],"b":{"a":10000000000000000,"z":7},"é":1}"#
        );
        assert_eq!(
            canonical(r#"{"k":7.1}"#),
            canonical(r#"{"k":7.10000000000000000}"#)
        );
        assert_ne!(
            canonical(r#"{"k":2.0000000000000001}"#),
            canonical(r#"{"k":2}"#)
        );
        assert_eq!(
            canonical(r#"{"b":1,"a":2,"b":3}"#),
            canonical(r#"{"a":2.0,"b":1e0}"#)
        );
        // Source order is kept by the plain writer.
        let value = parse(r#"{"b":1,"a":2}"#, 2).expect("valid");
        assert_eq!(
            to_json_text(&value, usize::MAX).as_deref(),
            Some(r#"{"b":1,"a":2}"#)
        );
    }

    #[test]
    fn canonical_text_respects_its_byte_limit() {
        let value = parse(r#"{"b":1,"a":2}"#, 2).expect("valid");
        let text = r#"{"a":2,"b":1}"#;
        assert_eq!(
            to_canonical_json_text(&value, text.len()).as_deref(),
            Some(text)
        );
        assert_eq!(to_canonical_json_text(&value, text.len() - 1), None);
    }

    #[test]
    fn normalize_numbers_writes_exact_decimals_within_a_total_bound() {
        let mut value = parse(r#"{"a":[1e3,7.10],"b":{"c":-0.0}}"#, 4).unwrap();
        assert!(normalize_numbers(&mut value, 9));
        assert_eq!(
            to_lexeme_json_text(&value, usize::MAX, false).as_deref(),
            Some(r#"{"a":[1000,7.1],"b":{"c":0}}"#)
        );
        // `1000`, `7.1` and `0` take 8 bytes together.
        let mut value = parse(r#"[1e3,7.10,0]"#, 2).unwrap();
        assert!(normalize_numbers(&mut value, 8));
        let mut value = parse(r#"[1e3,7.10,0]"#, 2).unwrap();
        assert!(!normalize_numbers(&mut value, 7));
        let mut huge = parse("[1e9999999]", 2).unwrap();
        assert!(!normalize_numbers(&mut huge, 1 << 20));
    }

    fn same(a: &str, b: &str) -> bool {
        let parse = |text: &str| parse(text, 8).unwrap_or_else(|e| panic!("{text}: {e:?}"));
        same_value(&parse(a), &parse(b))
    }

    #[test]
    fn same_value_compares_exact_decimals_without_expanding_them() {
        for (a, b) in [
            ("7.1", "7.10000000000000000"),
            ("7.1", "71e-1"),
            ("1e16", "10000000000000000"),
            ("1e16", "0.0001e20"),
            ("-1.5E-7", "-0.00000015"),
            ("0", "-0.0e-5"),
            ("0e99999999999999999999999", "0"),
            ("1e-100663297", "10e-100663298"),
            ("100000000000000000e127", "1e144"),
            ("1e9223372036854775807", "1e9223372036854775807"),
            ("1e-9223372036854775807", "10e-9223372036854775808"),
        ] {
            assert!(same(a, b), "{a} == {b}");
            assert!(same(b, a), "{b} == {a}");
        }
        for (a, b) in [
            ("2.0000000000000001", "2"),
            ("1", "-1"),
            ("1e-100663297", "1e-100663298"),
            ("1e200000000", "1e200000001"),
            ("12", "21"),
            ("0.1", "0"),
            // An exponent beyond i64 equals only its own lexeme.
            ("1e9223372036854775808", "10e9223372036854775807"),
            ("1", "true"),
            ("null", "0"),
            (r#""1""#, "1"),
        ] {
            assert!(!same(a, b), "{a} != {b}");
            assert!(!same(b, a), "{b} != {a}");
        }
        assert!(same("1e9223372036854775808", "1e9223372036854775808"));
    }

    #[test]
    fn same_value_compares_containers_by_member() {
        assert!(same(
            r#"{"b":[1.200,{"y":7.0}],"a":"x"}"#,
            r#"{"a":"x","b":[1.2,{"y":7}]}"#
        ));
        assert!(same(r#"{"b":1,"a":2,"b":3}"#, r#"{"a":2.0,"b":1e0}"#));
        assert!(!same(r#"{"a":1}"#, r#"{"a":1,"b":1}"#));
        assert!(!same(r#"{"a":1}"#, r#"{"b":1}"#));
        assert!(!same("[1,2]", "[2,1]"));
        assert!(!same("[1]", "[1,1]"));
        assert!(!same("[]", "{}"));
    }

    #[test]
    fn same_value_handles_max_depth_without_recursion() {
        let deep = parse(&nested_arrays(MAX_JSON_DEPTH), MAX_JSON_DEPTH).expect("valid");
        // Cloned and dropped on this thread: only the comparison runs on the
        // small stack.
        let copy = deep.clone();
        let equal = std::thread::scope(|scope| {
            std::thread::Builder::new()
                .stack_size(64 * 1024)
                .spawn_scoped(scope, || same_value(&deep, &copy))
                .expect("spawn")
                .join()
                .expect("no stack overflow")
        });
        assert!(equal);
    }

    #[test]
    fn set_replaces_in_place_or_appends() {
        let mut object = parse(r#"{"a":1,"b":2}"#, 2)
            .expect("valid")
            .as_object()
            .cloned()
            .expect("object");
        object.set("a", RawJsonValue::Null);
        object.set("c", RawJsonValue::Bool(true));
        let keys: Vec<&str> = object.iter().map(|(k, _)| k).collect();
        assert_eq!(keys, ["a", "b", "c"]);
        assert_eq!(object.get("a"), Some(&RawJsonValue::Null));
    }
}
