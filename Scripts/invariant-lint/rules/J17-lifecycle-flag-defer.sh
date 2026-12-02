#!/bin/sh
# J17: a lifecycle transition flag set to `true` must be cleared on every exit
# path: by a function-scoped `defer` in Swift and by a function-scoped
# `LifecycleTransitionGuard` RAII guard in Rust (`lifecycle.rs`). Without it,
# any early return, thrown error or panic leaves the flag raised and every
# later start/stop is refused as "already in progress".
#
# Scope covers both halves of the agent:
#   1. Swift (`Sources/MacDNSAgent`): any declared `is<Verb>ing*` stored Bool
#      must pair every `= true` with a function-scoped `defer` reset. Zero
#      Swift transition flags is allowed once all transition flags live in
#      Rust, because Rust transition flags are verified non-vacuously below.
#   2. Rust (`rust-resolver/crates/macdns-agent/src/lifecycle.rs`):
#      - `LifecycleState` declares `is_starting_services`,
#        `is_stopping_services`, and `is_restoring_services`
#      - `impl Drop for LifecycleTransitionGuard` resets all three to `false`
#        and calls `notify_all()`
#      - every function assigning any of the three flags to `true` binds a
#        function-scoped `LifecycleTransitionGuard::new` for the matching
#        `LifecycleFlag::{Starting,Stopping,Restoring}`
#
# Deliberately NOT enforced:
#   - the relative source position of the assignment and its defer/guard.
#   - App-side progress flags (`isLoadingLicense`, `isUpdatingBlocklist`). They
#     are cleared in async completion handlers by design and gate a spinner, not
#     a service transition.
set -u

LINT_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$LINT_DIR/lib/common.sh"

rule_begin "J17 lifecycle flag defer" "defer { flag = false }"

AGENT_DIR="$REPO_ROOT/Sources/MacDNSAgent"
LIFECYCLE="$REPO_ROOT/rust-resolver/crates/macdns-agent/src/lifecycle.rs"
AGENT_FFI="$REPO_ROOT/rust-resolver/crates/macdns-resolver/src/agent_ffi.rs"
if [ ! -d "$AGENT_DIR" ]; then
    report "$AGENT_DIR" 0 "the agent target is missing; the lifecycle flags moved"
    rule_end
fi
require_file "$LIFECYCLE" || rule_end
require_file "$AGENT_FFI" || rule_end

STATS="$LINT_TMP.stats"
RUST_STATS="$LINT_TMP.rust.stats"
FFI_REGION="$LINT_TMP.ffi.region"
trap 'rm -f "$LINT_TMP" "$LINT_ERR" "$STATS" "$RUST_STATS" "$FFI_REGION"' EXIT HUP INT TERM

SWIFT=$(swift_files "$AGENT_DIR")
assert_plain_paths "$SWIFT"
if [ -z "$SWIFT" ]; then
    report "$AGENT_DIR" 0 "no Swift sources in the agent target; the rule has lost its subject"
    rule_end
fi

# 1. Swift check: any remaining Swift transition flag still requires a
#    function-scoped `defer`. Zero Swift transition flags is permitted once
#    captive preparation moves to Rust, as long as Rust flags are checked
#    non-vacuously below.
lint_awk -f "$AWKLIB" -f "$LINT_DIR/lib/J17-flag-decl.awk" $SWIFT
FLAGS=$(cut -f3 <"$LINT_TMP" | sort -u | tr '\n' '|' | sed 's/|$//')
if [ -n "$FLAGS" ]; then
    : >"$STATS"
    lint_awk -v flags="$FLAGS" -v stats_out="$STATS" \
        -f "$AWKLIB" -f "$LINT_DIR/lib/J17-flag-defer.awk" $SWIFT
    report_stream "lifecycle flag"

    ASSIGNMENTS=$(cut -d' ' -f1 <"$STATS")
    PAIRS=$(cut -d' ' -f2 <"$STATS")
    if [ -z "$ASSIGNMENTS" ]; then
        rule_error "the flag pairing scanner produced no summary"
    fi
    if [ "$ASSIGNMENTS" -eq 0 ] && [ "$VIOLATIONS" -eq 0 ]; then
        report "$AGENT_DIR" 0 \
            "flags [$FLAGS] are declared but never set true; the transition guards moved to a shape this rule does not recognise"
    fi
    if [ "$PAIRS" -eq 0 ] && [ "$VIOLATIONS" -eq 0 ]; then
        report "$AGENT_DIR" 0 \
            "no flag/defer pairing was verified; the rule would have passed vacuously"
    fi
fi

# 2. Rust RAII guard enforcement on `lifecycle.rs`.
: >"$RUST_STATS"
lint_awk -v subject="$LIFECYCLE" -v stats_out="$RUST_STATS" \
    -f "$AWKLIB" -f "$LINT_DIR/lib/J17-rust-guard.awk" "$LIFECYCLE"
report_stream "Rust lifecycle guard"

RUST_ASSIGNMENTS=$(cut -d' ' -f1 <"$RUST_STATS")
RUST_PAIRS=$(cut -d' ' -f2 <"$RUST_STATS")
if [ -z "$RUST_ASSIGNMENTS" ]; then
    rule_error "the Rust lifecycle guard scanner produced no summary"
fi
if [ "$RUST_ASSIGNMENTS" -eq 0 ] && [ "$VIOLATIONS" -eq 0 ]; then
    report "$LIFECYCLE" 0 \
        "Rust lifecycle transition flags are declared but never set true; the transition guards moved to a shape this rule does not recognise"
fi
if [ "$RUST_PAIRS" -eq 0 ] && [ "$VIOLATIONS" -eq 0 ]; then
    report "$LIFECYCLE" 0 \
        "no Rust flag/LifecycleTransitionGuard pairing was verified; the rule would have passed vacuously"
fi

# 3. Rust FFI bridge (`agent_ffi.rs`): `"engine_abort_restore"` must delegate
#    to `.abort_restore(` rather than dropping the abort or mutating
#    `is_restoring_services` inline.
if ! region "$AGENT_FFI" '"engine_abort_restore"[ ]*=>' >"$FFI_REGION"; then
    report "$AGENT_FFI" 0 \
        'region /"engine_abort_restore"[ ]*=>/ not found; the FFI abort_restore bridge moved'
else
    lint_awk -v subject="$AGENT_FFI" \
        -f "$AWKLIB" -f "$LINT_DIR/lib/J17-agent-ffi.awk" "$FFI_REGION"
    report_stream "Rust FFI abort_restore bridge"
fi

rule_end
