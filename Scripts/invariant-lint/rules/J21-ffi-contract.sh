#!/bin/sh
# J21: the FFI contract between the agent and `libmacdns_resolver.dylib`.
#
# Enforced mechanically as three properties:
#   1. every `#[no_mangle] extern "C"` export catches panics and returns an
#      appropriate sentinel (`0` / `-1` for integers, NULL for pointers, nothing
#      for `void`)
#   2. every `CString::into_raw` hand-off belongs to a pointer-returning export
#      that names its `dns_*_free_*` reclaimer, and only that reclaimer calls
#      `CString::from_raw`
#   3. every Swift binding of such an export goes through `CoreJSONExport`
#      (`Sources/Shared`), the one helper that calls the export and releases
#      the pointer in a `defer` through that same free function
#
# The export table is discovered by parsing the crate, never hardcoded: a fixed
# list or count would break on the next legitimate export and get disabled, which
# is worse than no lint. Run with J21_INVENTORY=1 to print the discovered table.
#
# Depends on the `panic = "unwind"` compile guard in the crate's lib.rs:
# `catch_unwind` only yields a sentinel under that panic strategy, so neither
# check is sufficient alone.
set -u

LINT_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$LINT_DIR/lib/common.sh"

rule_begin "J21 ffi contract" "must catch panics and return a sentinel"

RUST_SRC="$REPO_ROOT/rust-resolver/crates/macdns-resolver/src"
CONFIG_SRC="$REPO_ROOT/rust-resolver/crates/macdns-config/src"
CAPTIVE_SRC="$REPO_ROOT/rust-resolver/crates/macdns-captive/src"
LICENSE_SRC="$REPO_ROOT/rust-resolver/crates/macdns-license/src"
AGENT_SRC="$REPO_ROOT/rust-resolver/crates/macdns-agent/src"
PAIRS="$LINT_TMP.pairs"
INV="$LINT_TMP.inventory"
BINDINGS="$LINT_TMP.bindings"
HELPER="$REPO_ROOT/Sources/Shared/CoreJSONExport.swift"
trap 'rm -f "$LINT_TMP" "$LINT_ERR" "$PAIRS" "$INV" "$BINDINGS"' EXIT HUP INT TERM

if [ ! -d "$RUST_SRC" ]; then
    report "$RUST_SRC" 0 "resolver crate source directory is missing; the FFI surface moved"
    rule_end
fi

RUST=$(rust_files "$RUST_SRC")
assert_plain_paths "$RUST"

# 1 + 2. Panic guards, sentinels and CString ownership, all read off the same
# discovered export table. The producer/free pairs it resolves feed check 3.
: >"$PAIRS"
lint_awk -v srcdir="$RUST_SRC" \
    -v pairs_out="$PAIRS" \
    -v inventory_out="$INV" \
    -f "$AWKLIB" -f "$LINT_DIR/lib/J21-ffi-rust.awk" $RUST
report_stream "FFI contract"

# 2b. `macdns-config`, `macdns-captive`, `macdns-license`, and `macdns-agent` are pure-Rust rlibs with zero FFI surface.
for PURE_SRC in "$CONFIG_SRC" "$CAPTIVE_SRC" "$LICENSE_SRC" "$AGENT_SRC"; do
    if [ -d "$PURE_SRC" ]; then
        PURE_RUST=$(rust_files "$PURE_SRC")
        assert_plain_paths "$PURE_RUST"
        if [ -n "$PURE_RUST" ]; then
            lint_awk -f "$AWKLIB" -f "$LINT_DIR/lib/J21-ffi-config.awk" $PURE_RUST
            report_stream "FFI contract"
        fi
    fi
done

# The discovered export table, on request. Written to a file rather than stderr
# because lint_awk reserves a scanner's stderr for crash diagnostics.
if [ -n "${J21_INVENTORY:-}" ] && [ -s "$INV" ]; then
    cat "$INV"
fi

# 3. Swift releases every Rust-owned C string in a `defer`, through the matching
# free function. Swift reaches the exports via `dlsym`, so the bound
# function-pointer property is resolved from its `sym("<symbol>")` line.
SWIFT=$(swift_files "$REPO_ROOT/Sources")
assert_plain_paths "$SWIFT"

# 3a. The helper holds the export and its free function privately and calls the
# export only where a `defer` releases the result. Its callers may only forward
# arguments to the export, so they cannot call it twice or keep the pointer.
if require_file "$HELPER"; then
    lint_awk -f "$AWKLIB" -f "$LINT_DIR/lib/J21-ffi-helper.awk" "$HELPER"
    while IFS="$TAB" read -r _line _text; do
        [ -n "$_line" ] || continue
        report "$HELPER" "$_line" "FFI ownership: $_text"
    done <"$LINT_TMP"
fi
lint_awk -v re='(^|[^A-Za-z0-9_])callAndRelease([^A-Za-z0-9_]|$)' \
    -v allow='[.]?callAndRelease[ ]*[{][ ]*[$]0[ ]*[(][^(){}$]*[)][ ]*[}]|func[ ]+callAndRelease[ ]*[(]' \
    -f "$AWKLIB" -f "$GREP_CODE_AWK" $SWIFT
report_stream "FFI ownership: callAndRelease must be called as { \$0(arguments) }"

# 3b. Each export is bound through the helper with its own free function, and
# neither is ever kept as a property a caller could invoke on its own.
while IFS="$TAB" read -r producer freefn; do
    [ -n "$producer" ] || continue

    lint_awk -v producer="$producer" -v freefn="$freefn" \
        -f "$AWKLIB" -f "$LINT_DIR/lib/J21-ffi-bindings.awk" $SWIFT
    cp "$LINT_TMP" "$BINDINGS"
    if ! awk -F "$TAB" '$3 == "helper" { found = 1 } END { exit !found }' "$BINDINGS"; then
        report "$RUST_SRC" 0 "$producer returns an owned C string but no CoreJSONExport binding calls it"
    fi
    while IFS="$TAB" read -r bindfile bindline kind text; do
        case "$kind" in
            producer | free)
                report "$bindfile" "$bindline" "$text is bound as a property; bind $producer through CoreJSONExport"
                ;;
            error)
                report "$bindfile" "$bindline" "$text"
                ;;
        esac
    done <"$BINDINGS"
done <"$PAIRS"

rule_end
