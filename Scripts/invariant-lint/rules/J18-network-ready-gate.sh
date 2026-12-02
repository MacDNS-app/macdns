#!/bin/sh
# J18: agent-originated external network work is gated by NetworkReadyGate.
#
# Content Filter activation kills connections opened before the NetworkExtension
# stack settles, and they then stall for the full request timeout. The fix is a
# single boot-time gate (`macdns_agent::network_ready::NetworkReadyGate`), and
# this rule checks that every agent-originated start still goes through it:
#   1. AGENTS.md still documents and enumerates the gated work
#   2. Rust `macdns-agent/src/`: every `start_blocklist_scheduler(` and
#      `force_blocklist_update(` runs inside `network_ready_gate.run(` (or a
#      positive `network_ready_gate.is_ready()` guard for scheduler),
#      `engine.rs` spawns `UpdateChecker::run_scheduled_checks(` with the gate
#      and arms the timeout fallback, `update_checker.rs` awaits `gate.wait()`,
#      and `captive_orch.rs` releases `network_ready_gate.mark_ready(`.
#   3. Swift `Sources/MacDNSAgent/`: no `URLSession` outside
#      `MacOSURLSessionTransport.swift`, no `"network_ready_initially_open"`
#      other than literal `false`, and no `"engine_network_ready_mark"` in live
#      mode (only inside a `guard !environment.isLive` test helper).
#   4. Rust FFI `agent_ffi.rs`: `AgentHandleConfig.network_ready_initially_open`
#      defaults to false (closed) and `AgentEngine::new` constructs the gate
#      closed unless explicitly opted in.
set -u

LINT_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$LINT_DIR/lib/common.sh"

rule_begin "J18 network-ready gate" "Agent-originated external network work"

AGENT_DIR="$REPO_ROOT/Sources/MacDNSAgent"
AGENT_MAIN="$AGENT_DIR/MacDNSAgent.swift"
AGENT_RUST_DIR="$REPO_ROOT/rust-resolver/crates/macdns-agent/src"
LIFECYCLE="$AGENT_RUST_DIR/lifecycle.rs"
BLOCKLIST_OPS="$AGENT_RUST_DIR/blocklist_ops.rs"
ENGINE="$AGENT_RUST_DIR/engine.rs"
CAPTIVE_ORCH="$AGENT_RUST_DIR/captive_orch.rs"
UPDATE_CHECKER="$AGENT_RUST_DIR/update_checker.rs"
AGENT_FFI="$REPO_ROOT/rust-resolver/crates/macdns-resolver/src/agent_ffi.rs"
RUST_INV="$LINT_TMP.rust.inventory"
BRIDGE_INV="$LINT_TMP.bridge.inventory"
trap 'rm -f "$LINT_TMP" "$LINT_ERR" "$RUST_INV" "$BRIDGE_INV"' EXIT HUP INT TERM

if [ ! -d "$AGENT_DIR" ]; then
    report "$AGENT_DIR" 0 "the agent target is missing; the invariant's subject moved"
    rule_end
fi
require_file "$AGENT_MAIN" || rule_end
require_file "$LIFECYCLE" || rule_end
require_file "$BLOCKLIST_OPS" || rule_end
require_file "$ENGINE" || rule_end
require_file "$CAPTIVE_ORCH" || rule_end
require_file "$UPDATE_CHECKER" || rule_end
require_file "$AGENT_FFI" || rule_end

AGENT_SWIFT=$(swift_files "$AGENT_DIR")
AGENT_RUST=$(rust_files "$AGENT_RUST_DIR")
assert_plain_paths "$AGENT_SWIFT"
assert_plain_paths "$AGENT_RUST"
if [ -z "$AGENT_SWIFT" ]; then
    report "$AGENT_DIR" 0 "no Swift source in the agent target; the rule checked nothing"
    rule_end
fi

# Verify the invariant bullet still enumerates which agent-originated network work is gated.
TOKENS=$(awk -v anchor="$RULE_ANCHOR" -f "$LINT_DIR/lib/J18-doc-inventory.awk" "$AGENTS_MD" 2>"$LINT_ERR") ||
    rule_error "documented-inventory scanner failed"
: >"$LINT_ERR"
if [ -z "$TOKENS" ]; then
    report "$AGENTS_MD" 0 \
        "the invariant bullet no longer enumerates which agent-originated network work is gated; J18 has no inventory to enforce"
    rule_end
fi

# Rust agent gate across lifecycle, blocklist_ops, engine, captive_orch, and update_checker.
lint_awk -v lifecycle="$LIFECYCLE" -v blocklist_ops="$BLOCKLIST_OPS" \
    -v engine="$ENGINE" -v captive_orch="$CAPTIVE_ORCH" -v update_checker="$UPDATE_CHECKER" \
    -v inventory_out="$RUST_INV" \
    -f "$AWKLIB" -f "$LINT_DIR/lib/J18-rust-gate.awk" $AGENT_RUST
report_stream "Rust network-ready gate"

# Swift agent boundary: no ungated URLSession, no non-false network_ready_initially_open,
# and no live-mode engine_network_ready_mark.
lint_awk -v subject="$AGENT_MAIN" -v inventory_out="$BRIDGE_INV" \
    -f "$AWKLIB" -f "$LINT_DIR/lib/J18-swift-bridge.awk" $AGENT_SWIFT
report_stream "Swift agent network-ready boundary"

# Rust FFI handle config & AgentEngine gate construction.
lint_awk -v subject="$AGENT_FFI" \
    -f "$AWKLIB" -f "$LINT_DIR/lib/J18-agent-ffi.awk" "$AGENT_FFI"
report_stream "Rust FFI network-ready gate default"

if [ -n "${J18_INVENTORY:-}" ]; then
    [ -s "$RUST_INV" ] && cat "$RUST_INV"
    [ -s "$BRIDGE_INV" ] && cat "$BRIDGE_INV"
fi

rule_end
