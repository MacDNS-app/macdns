// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Standard base64 (RFC 4648 section 4, padded) for the `*_b64` members of
//! op requests and answers. Swift writes and reads them with `Data`'s
//! `base64EncodedString()` and `init(base64Encoded:)`.
//!
//! Hand-written because the plan fixes this crate's dependencies to `serde`,
//! `serde_json`, `idna` and `libc`.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Marks a byte outside the alphabet in [`SEXTETS`].
const INVALID: u8 = 0xff;

/// The value of each alphabet byte, [`INVALID`] for every other byte.
const SEXTETS: [u8; 256] = {
    let mut table = [INVALID; 256];
    let mut index = 0;
    while index < 64 {
        table[ALPHABET[index] as usize] = index as u8;
        index += 1;
    }
    table
};

/// Decodes canonical standard base64: padded to a multiple of 4, no
/// whitespace, and zero bits after the last byte, so each byte string has
/// exactly one accepted encoding. `None` for anything else.
pub fn decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let (body, last) = match bytes.len() {
        0 => return Some(Vec::new()),
        len => bytes.split_at(len - 4),
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let (groups, _) = body.as_chunks::<4>();
    for chunk in groups {
        let group = sextets(chunk)?;
        out.extend_from_slice(&group.to_be_bytes()[1..]);
    }

    let padding = match last {
        [_, _, b'=', b'='] => 2,
        [_, _, _, b'='] => 1,
        _ => 0,
    };
    let mut padded = [b'A'; 4];
    padded[..4 - padding].copy_from_slice(&last[..4 - padding]);
    let group = sextets(&padded)?;
    // The bits the last byte does not use must be zero.
    let unused_mask = [0, 0xff, 0xffff][padding];
    if group & unused_mask != 0 {
        return None;
    }
    out.extend_from_slice(&group.to_be_bytes()[1..4 - padding]);
    Some(out)
}

/// The 24 bits of four alphabet bytes, `None` when one is outside it.
fn sextets(chunk: &[u8]) -> Option<u32> {
    let mut group = 0u32;
    for &byte in chunk {
        let value = SEXTETS[byte as usize];
        if value == INVALID {
            return None;
        }
        group = (group << 6) | u32::from(value);
    }
    Some(group)
}

pub fn encode(bytes: &[u8]) -> String {
    let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    let symbol = |group: u32, shift: u32| ALPHABET[((group >> shift) & 0x3f) as usize];
    let (groups, remainder) = bytes.as_chunks::<3>();
    for chunk in groups {
        let group = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.extend_from_slice(&[
            symbol(group, 18),
            symbol(group, 12),
            symbol(group, 6),
            symbol(group, 0),
        ]);
    }
    match *remainder {
        [b0] => {
            let group = u32::from(b0) << 16;
            out.extend_from_slice(&[symbol(group, 18), symbol(group, 12), b'=', b'=']);
        }
        [b0, b1] => {
            let group = (u32::from(b0) << 16) | (u32::from(b1) << 8);
            out.extend_from_slice(&[symbol(group, 18), symbol(group, 12), symbol(group, 6), b'=']);
        }
        _ => {}
    }
    String::from_utf8(out).expect("the base64 alphabet is ASCII")
}

#[cfg(test)]
mod tests {
    use super::{decode, encode};

    #[test]
    fn rfc_4648_test_vectors() {
        let vectors = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (input, expected) in vectors {
            assert_eq!(encode(input.as_bytes()), expected, "{input:?}");
            assert_eq!(
                decode(expected).as_deref(),
                Some(input.as_bytes()),
                "{expected:?}"
            );
        }
    }

    #[test]
    fn decode_round_trips_every_length_and_byte() {
        let all: Vec<u8> = (0..=255).collect();
        for len in 0..all.len() {
            let encoded = encode(&all[..len]);
            assert_eq!(decode(&encoded).as_deref(), Some(&all[..len]), "{len}");
        }
    }

    #[test]
    fn decode_accepts_only_the_canonical_encoding() {
        for rejected in [
            "Zg",
            "Zg=",
            "Zm9",
            "Zg==Zg==",
            "Z===",
            "====",
            "Zh==",
            "Zm9=",
            "Zm-v",
            "Zm_v",
            "Zm9v\n",
            " Zm9v",
            "Zm9v ",
            "Zm=v",
            "Z\u{e9}9v",
        ] {
            assert_eq!(decode(rejected), None, "{rejected:?}");
        }
        assert_eq!(decode("Zm8=").as_deref(), Some(&b"fo"[..]));
        assert_eq!(decode("Zg==").as_deref(), Some(&b"f"[..]));
    }

    #[test]
    fn uses_the_standard_alphabet_for_every_symbol() {
        let bytes: Vec<u8> = vec![
            0x00, 0x10, 0x83, 0x10, 0x51, 0x87, 0x20, 0x92, 0x8b, 0xff, 0xff, 0xfe,
        ];
        assert_eq!(encode(&bytes), "ABCDEFGHIJKL///+");
        assert_eq!(encode(&[0xfb, 0xff]), "+/8=");
    }

    #[test]
    fn encodes_every_byte_value_like_a_known_reference() {
        let all: Vec<u8> = (0..=255).collect();
        let encoded = encode(&all);
        assert_eq!(encoded.len(), 344);
        assert!(encoded.starts_with("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g"));
        assert!(encoded.ends_with("8/T19vf4+fr7/P3+/w=="));
    }
}
