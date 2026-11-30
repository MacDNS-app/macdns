// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The whitespace that Swift's `trimmingCharacters(in: .whitespacesAndNewlines)`
//! removes on Darwin. Configuration written by earlier builds was checked with
//! that set, so every "no surrounding whitespace" rule and every trim that
//! stands in for a Swift trim uses it instead of Rust's `char::is_whitespace`.
//!
//! The two differ in one code point: Darwin counts U+200B ZERO WIDTH SPACE as
//! whitespace, Unicode's `White_Space` property does not. U+FEFF and U+180E
//! are whitespace for neither.

/// Every Unicode scalar in Darwin's `CharacterSet.whitespacesAndNewlines`,
/// ascending. Read by enumerating all scalars against the set on macOS.
pub(crate) const FOUNDATION_WHITESPACE: [char; 26] = [
    '\u{0009}', '\u{000A}', '\u{000B}', '\u{000C}', '\u{000D}', '\u{0020}', '\u{0085}', '\u{00A0}',
    '\u{1680}', '\u{2000}', '\u{2001}', '\u{2002}', '\u{2003}', '\u{2004}', '\u{2005}', '\u{2006}',
    '\u{2007}', '\u{2008}', '\u{2009}', '\u{200A}', '\u{200B}', '\u{2028}', '\u{2029}', '\u{202F}',
    '\u{205F}', '\u{3000}',
];

pub(crate) fn is_foundation_whitespace(ch: char) -> bool {
    FOUNDATION_WHITESPACE.binary_search(&ch).is_ok()
}

/// `text.trimmingCharacters(in: .whitespacesAndNewlines)`.
pub(crate) fn trim_foundation_whitespace(text: &str) -> &str {
    text.trim_matches(is_foundation_whitespace)
}

/// True when `text` starts or ends with Foundation whitespace, the case where
/// Swift's `text == text.trimmingCharacters(in: .whitespacesAndNewlines)` is
/// false.
pub(crate) fn has_surrounding_foundation_whitespace(text: &str) -> bool {
    trim_foundation_whitespace(text).len() != text.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted_and_has_the_26_darwin_members() {
        assert_eq!(FOUNDATION_WHITESPACE.len(), 26);
        assert!(FOUNDATION_WHITESPACE
            .windows(2)
            .all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn darwin_set_is_unicode_white_space_plus_zero_width_space() {
        // A Unicode update to `char::is_whitespace` fails this test, and the
        // table has to be read again from Darwin before it is changed.
        for ch in (0..=0x10FFFF).filter_map(char::from_u32) {
            assert_eq!(
                is_foundation_whitespace(ch),
                ch.is_whitespace() || ch == '\u{200B}',
                "U+{:04X}",
                ch as u32
            );
        }
    }

    #[test]
    fn trims_only_the_ends() {
        assert_eq!(
            trim_foundation_whitespace("\u{200B}\u{3000} a\u{200B}b \u{85}\u{200B}"),
            "a\u{200B}b"
        );
        assert!(has_surrounding_foundation_whitespace("192.0.2.1\u{200B}"));
        assert!(has_surrounding_foundation_whitespace("\u{200B}"));
        assert!(!has_surrounding_foundation_whitespace("a\u{200B}b"));
        assert!(!has_surrounding_foundation_whitespace("\u{FEFF}a\u{180E}"));
        assert!(!has_surrounding_foundation_whitespace(""));
    }
}
