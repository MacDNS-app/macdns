// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

use super::*;
use std::path::PathBuf;

/// A fresh directory under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("macdns-state-file-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn state(&self) -> PathBuf {
        self.0.join("state.json")
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.0)
            .expect("list")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .into_string()
                    .expect("UTF-8")
            })
            .collect();
        names.sort();
        names
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn read_bytes_as_state(dir: &TempDir, bytes: &[u8]) -> StateRead {
    std::fs::write(dir.state(), bytes).expect("write");
    read(&dir.state())
}

fn valid(read: StateRead) -> JsonObject {
    match read {
        StateRead::Valid(document) => document,
        other => panic!("expected a document, got {other:?}"),
    }
}

/// `{"d":` + `n - 1` arrays around `inner` + `}`: `n` open containers, plus
/// those of `inner`.
fn nested(n: usize, inner: &str) -> String {
    format!(
        "{{\"d\":{}{inner}{}}}",
        "[".repeat(n - 1),
        "]".repeat(n - 1)
    )
}

#[test]
fn a_missing_file_and_a_dangling_symlink_are_missing() {
    let dir = TempDir::new("missing");
    assert_eq!(read(&dir.state()), StateRead::Missing);
    std::os::unix::fs::symlink(dir.0.join("nowhere.json"), dir.state()).expect("symlink");
    assert_eq!(read(&dir.state()), StateRead::Missing);
}

#[test]
fn a_symlink_is_followed() {
    let dir = TempDir::new("symlink");
    std::fs::write(dir.0.join("real.json"), br#"{"configRevision":7}"#).expect("write");
    std::os::unix::fs::symlink("real.json", dir.state()).expect("symlink");
    let document = valid(read(&dir.state()));
    assert!(document.get("configRevision").is_some());
}

#[test]
fn a_directory_or_a_fifo_is_an_io_failure_and_never_blocks() {
    let dir = TempDir::new("special");
    std::fs::create_dir(dir.state()).expect("mkdir");
    assert!(matches!(read(&dir.state()), StateRead::Io(reason) if reason.contains("directory")));

    let fifo = dir.0.join("fifo.json");
    let path = std::ffi::CString::new(fifo.to_str().expect("UTF-8")).expect("path");
    // SAFETY: a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    // Without a writer, a blocking open would never return.
    assert!(matches!(read(&fifo), StateRead::Io(reason) if reason.contains("regular")));
}

#[test]
fn sixteen_mib_is_read_and_one_byte_more_is_never_parsed() {
    let dir = TempDir::new("size");
    let file = |total: usize| {
        let mut bytes = br#"{"pad":""#.to_vec();
        bytes.resize(total - 2, b'x');
        bytes.extend_from_slice(br#""}"#);
        bytes
    };
    let limit = MAX_STATE_FILE_BYTES as usize;
    valid(read_bytes_as_state(&dir, &file(limit)));
    assert_eq!(
        read_bytes_as_state(&dir, &file(limit + 1)),
        StateRead::TooLarge(MAX_STATE_FILE_BYTES + 1)
    );
    // Not JSON at all: refused for its size before any parsing.
    assert_eq!(
        read_bytes_as_state(&dir, &vec![b'{'; limit + 1]),
        StateRead::TooLarge(MAX_STATE_FILE_BYTES + 1)
    );
}

#[test]
fn every_unicode_encoding_reads_the_same_document() {
    let dir = TempDir::new("encodings");
    let text = r#"{"schemaVersion":2,"label":"Zürich ☃"}"#;
    let utf16 = |big_endian: bool| -> Vec<u8> {
        text.encode_utf16()
            .flat_map(|unit| {
                if big_endian {
                    unit.to_be_bytes()
                } else {
                    unit.to_le_bytes()
                }
            })
            .collect()
    };
    let utf32 = |big_endian: bool| -> Vec<u8> {
        text.chars()
            .flat_map(|ch| {
                let scalar = ch as u32;
                if big_endian {
                    scalar.to_be_bytes()
                } else {
                    scalar.to_le_bytes()
                }
            })
            .collect()
    };
    let expected = valid(read_bytes_as_state(&dir, text.as_bytes()));
    let with_bom = |bom: &[u8], body: Vec<u8>| [bom.to_vec(), body].concat();
    for (label, bytes) in [
        (
            "UTF-8 BOM",
            with_bom(&[0xEF, 0xBB, 0xBF], text.as_bytes().to_vec()),
        ),
        ("UTF-16BE", utf16(true)),
        ("UTF-16LE", utf16(false)),
        ("UTF-32BE", utf32(true)),
        ("UTF-32LE", utf32(false)),
        ("UTF-16BE BOM", with_bom(&[0xFE, 0xFF], utf16(true))),
        ("UTF-16LE BOM", with_bom(&[0xFF, 0xFE], utf16(false))),
        ("UTF-32BE BOM", with_bom(&[0, 0, 0xFE, 0xFF], utf32(true))),
        ("UTF-32LE BOM", with_bom(&[0xFF, 0xFE, 0, 0], utf32(false))),
    ] {
        assert_eq!(
            valid(read_bytes_as_state(&dir, &bytes)),
            expected,
            "{label}"
        );
    }
}

#[test]
fn a_trailing_comma_and_duplicate_keys_read_as_foundation_read_them() {
    let dir = TempDir::new("lenient");
    let document = valid(read_bytes_as_state(&dir, br#"{"schemaVersion":2,}"#));
    assert_eq!(document.len(), 1);
    let document = valid(read_bytes_as_state(
        &dir,
        br#"{"configRevision":3,"configRevision":4}"#,
    ));
    assert_eq!(
        json_codec::config_revision_field(&document),
        json_codec::IntegerField::Value(3)
    );
}

#[test]
fn what_is_not_a_json_object_is_invalid() {
    let dir = TempDir::new("invalid");
    for bytes in [
        &b""[..],
        br#"{"configRevision":4,"#,
        b"[1,2]",
        b"7",
        b"{\"a\":1} // comment",
        &[0xC3, 0x28][..],
    ] {
        assert!(
            matches!(read_bytes_as_state(&dir, bytes), StateRead::Invalid(_)),
            "{:?}",
            String::from_utf8_lossy(bytes)
        );
    }
}

#[test]
fn numbers_beyond_f64_no_longer_refuse_the_file() {
    let dir = TempDir::new("numbers");
    let document = valid(read_bytes_as_state(&dir, br#"{"future":1e310,"n":-1e310}"#));
    assert_eq!(document.len(), 2);
}

/// Foundation reads 513 open containers when the innermost is empty and 512
/// when it holds anything.
#[test]
fn the_nesting_limit_is_foundations() {
    let dir = TempDir::new("depth");
    for (text, readable) in [
        (nested(512, "1"), true),
        (nested(512, "{}"), true),
        (nested(513, ""), true),
        (nested(512, r#"{"k":1}"#), false),
        (nested(513, "1"), false),
        (nested(513, "[]"), false),
        (nested(514, ""), false),
    ] {
        let read = read_bytes_as_state(&dir, text.as_bytes());
        assert_eq!(
            matches!(read, StateRead::Valid(_)),
            readable,
            "{}: {read:?}",
            &text[text.len() - 20..]
        );
    }
}

#[test]
fn write_atomic_replaces_the_file_and_leaves_no_temporary() {
    let dir = TempDir::new("write");
    std::fs::write(dir.0.join("real.json"), b"old").expect("write");
    std::os::unix::fs::symlink("real.json", dir.state()).expect("symlink");

    write_atomic(&dir.state(), b"{}").expect("written");
    assert_eq!(std::fs::read(dir.state()).expect("read"), b"{}");
    assert!(
        !std::fs::symlink_metadata(dir.state())
            .expect("metadata")
            .file_type()
            .is_symlink(),
        "the symlink is replaced, as Foundation's atomic write replaced it"
    );
    assert_eq!(
        std::fs::read(dir.0.join("real.json")).expect("read"),
        b"old"
    );
    assert_eq!(dir.names(), ["real.json", "state.json"]);
}

#[test]
fn write_atomic_refuses_more_than_sixteen_mib_before_touching_the_disk() {
    let dir = TempDir::new("write-limit");
    std::fs::write(dir.state(), b"kept").expect("write");
    let error = write_atomic(&dir.state(), &vec![b' '; MAX_STATE_FILE_BYTES as usize + 1])
        .expect_err("too large");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(std::fs::read(dir.state()).expect("read"), b"kept");
    assert_eq!(dir.names(), ["state.json"]);

    write_atomic(&dir.state(), &vec![b' '; MAX_STATE_FILE_BYTES as usize]).expect("at the limit");
}

fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o7777
}

fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

#[test]
fn write_atomic_keeps_the_permission_bits_of_the_file_it_replaces() {
    let dir = TempDir::new("write-mode");
    for kept in [0o600, 0o640, 0o644, 0o400] {
        std::fs::write(dir.state(), b"old").expect("write");
        set_mode(&dir.state(), kept);
        write_atomic(&dir.state(), b"{}").expect("written");
        assert_eq!(mode(&dir.state()), kept, "{kept:o}");
        assert_eq!(std::fs::read(dir.state()).expect("read"), b"{}");
        set_mode(&dir.state(), 0o600);
        std::fs::remove_file(dir.state()).expect("remove");
    }
}

#[test]
fn write_atomic_never_copies_setuid_setgid_or_sticky_bits() {
    let dir = TempDir::new("write-mode-special");
    std::fs::write(dir.state(), b"old").expect("write");
    set_mode(&dir.state(), 0o4755);
    write_atomic(&dir.state(), b"{}").expect("written");
    assert_eq!(mode(&dir.state()), 0o755);
}

#[test]
fn write_atomic_over_a_symlink_takes_the_target_bits_never_the_links() {
    let dir = TempDir::new("write-mode-symlink");
    std::fs::write(dir.0.join("real.json"), b"old").expect("write");
    set_mode(&dir.0.join("real.json"), 0o600);
    std::os::unix::fs::symlink("real.json", dir.state()).expect("symlink");
    write_atomic(&dir.state(), b"{}").expect("written");
    assert_eq!(mode(&dir.state()), 0o600);
}

#[test]
fn write_atomic_creates_a_new_file_as_foundation_does() {
    // Foundation's `.atomic` write creates a missing file with 0666 less the
    // umask, the mode `File::create` gets.
    let dir = TempDir::new("write-mode-new");
    let reference = dir.0.join("reference");
    File::create(&reference).expect("create");
    write_atomic(&dir.state(), b"{}").expect("written");
    assert_eq!(mode(&dir.state()), mode(&reference));
}

#[test]
fn write_atomic_into_a_missing_directory_fails_without_creating_it() {
    let dir = TempDir::new("write-parent");
    let missing = dir.0.join("absent").join("state.json");
    assert!(write_atomic(&missing, b"{}").is_err());
    assert!(!dir.0.join("absent").exists());
}

#[test]
fn rename_no_replace_never_overwrites() {
    let dir = TempDir::new("rename");
    let target = dir.0.join("state.json.quarantine-0");
    std::fs::write(dir.state(), b"new").expect("write");
    std::fs::write(&target, b"earlier").expect("write");

    let error = rename_no_replace(&dir.state(), &target).expect_err("taken");
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(&target).expect("read"), b"earlier");
    assert_eq!(std::fs::read(dir.state()).expect("read"), b"new");

    let free = dir.0.join("state.json.quarantine-0-2");
    rename_no_replace(&dir.state(), &free).expect("free name");
    assert_eq!(std::fs::read(&free).expect("read"), b"new");
    assert!(!dir.state().exists());
}

#[test]
fn rename_no_replace_moves_a_symlink_not_its_target() {
    let dir = TempDir::new("rename-link");
    std::fs::write(dir.0.join("real.json"), b"x").expect("write");
    std::os::unix::fs::symlink("real.json", dir.state()).expect("symlink");
    let target = dir.0.join("moved");
    rename_no_replace(&dir.state(), &target).expect("moved");
    assert_eq!(
        std::fs::read_link(&target).expect("link"),
        Path::new("real.json")
    );
    assert_eq!(std::fs::read(dir.0.join("real.json")).expect("read"), b"x");
}

#[test]
fn file_text_is_pretty_until_the_indentation_passes_the_limit() {
    let small = json_codec::parse(r#"{"b":[1e3],"a":1}"#, 4).unwrap();
    assert_eq!(
        file_text(&small).as_deref(),
        Some("{\n  \"a\" : 1,\n  \"b\" : [\n    1e3\n  ]\n}")
    );
    // About 15 MiB compact, past 16 MiB once each element takes its own
    // indented line.
    let count = 15 * 1024 * 1024 / 4;
    let wide = format!(r#"{{"k":[{}],"a":1}}"#, vec!["1e3"; count].join(","));
    let wide = json_codec::parse(&wide, 4).unwrap();
    let text = file_text(&wide).expect("fits compact");
    assert!(
        text.starts_with(r#"{"a":1,"k":[1e3,1e3"#),
        "{}",
        &text[..40]
    );
    let too_wide = format!(r#"{{"k":[{}]}}"#, vec!["1e3"; 4_300_000].join(","));
    assert_eq!(file_text(&json_codec::parse(&too_wide, 4).unwrap()), None);
}
