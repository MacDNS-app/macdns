#!/bin/sh
# J20: the resolver dylib is opened once per process lifetime in CoreDylib.swift
# and never released.
#
# The signing half of this invariant (`--options runtime`, matching team
# identity) is enforced by `verify_signing` in Sources/MacDNS/Makefile, which is
# the only place it CAN be enforced: it needs signed artifacts that only
# `make release` produces. This rule covers the half that check cannot reach,
# whose failure is not a bad build but a crash on the next `start()`, on a
# machine that already shipped.
#
# Enforced mechanically as five properties across Shared, MacDNSAgent and MacDNS:
#   1. exactly one `dlopen` across Sources/Shared, Sources/MacDNSAgent and
#      Sources/MacDNS
#   2. that sole `dlopen` resides in Sources/Shared/CoreDylib.swift
#   3. its result is stored in a `var` property that outlives the call, not in a
#      local that dies with it
#   4. that call is preceded by a `<handle> == nil` early exit, so calling the
#      loader twice loads the dylib once
#   5. no `dlclose` anywhere across the three targets, and the handle is never
#      assigned `nil`
#
# Property 5 is deliberately stated over the handle rather than over `stop()` by
# name: clearing the handle anywhere defeats property 4 just as thoroughly, and
# a rule keyed on a method name stops enforcing the moment that method is
# renamed. When the offending assignment does sit inside a `stop`-prefixed
# method, the message says so, because that is the case AGENTS.md calls out.
#
# Nothing here is a name list for the handle property. It is discovered by
# following what the `dlopen` result is stored into, so renaming it needs no
# lint change.
#
# Scope limits, stated plainly:
#   - `dlsym` is NOT counted. Resolving further FFI symbols from an already open
#     handle is the whole point of keeping it; new entrypoints are free to add
#     lookups and this rule stays green.
#   - Sources/Shared, Sources/MacDNSAgent and Sources/MacDNS are all scanned so
#     neither the App nor the Agent can open a second handle or bypass CoreDylib.
#   - the handle-clearing scan is limited to the file that owns the handle,
#     because `handle = nil` is an ordinary statement elsewhere in a codebase.
#
# Run with J20_HANDLE=1 to print what the scanner discovered.
set -u

LINT_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$LINT_DIR/lib/common.sh"

rule_begin "J20 dylib handle lifetime" "loaded once per agent lifetime"

SHARED_DIR="$REPO_ROOT/Sources/Shared"
AGENT_DIR="$REPO_ROOT/Sources/MacDNSAgent"
APP_DIR="$REPO_ROOT/Sources/MacDNS"
OWNER_FILE="$SHARED_DIR/CoreDylib.swift"
DUMP="$LINT_TMP.handle"
trap 'rm -f "$LINT_TMP" "$LINT_ERR" "$DUMP"' EXIT HUP INT TERM

MISSING_DIR=0
for _dir in "$SHARED_DIR" "$AGENT_DIR" "$APP_DIR"; do
    if [ ! -d "$_dir" ]; then
        report "$_dir" 0 "expected Swift target directory is missing; the invariant's subject moved"
        MISSING_DIR=1
    fi
done
if [ "$MISSING_DIR" -ne 0 ]; then
    rule_end
fi

TARGET_SWIFT=$(swift_files "$SHARED_DIR" "$AGENT_DIR" "$APP_DIR")
assert_plain_paths "$TARGET_SWIFT"
if [ -z "$TARGET_SWIFT" ]; then
    report "$REPO_ROOT/Sources" 0 "no Swift source in Shared, MacDNSAgent or MacDNS; the rule checked nothing"
    rule_end
fi

lint_awk -v scope="$REPO_ROOT/Sources" -v owner_file="$OWNER_FILE" -v dump_out="$DUMP" \
    -f "$AWKLIB" -f "$LINT_DIR/lib/J20-dylib-handle.awk" $TARGET_SWIFT
report_stream "dylib handle"

# Written to a file rather than stderr because lint_awk reserves a scanner's
# stderr for crash diagnostics.
if [ -n "${J20_HANDLE:-}" ] && [ -s "$DUMP" ]; then
    cat "$DUMP"
fi

rule_end
