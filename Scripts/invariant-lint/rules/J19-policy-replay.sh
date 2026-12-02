#!/bin/sh
# J19: override / forward-zone policy lives in memory in the Rust resolver, so
# `state.json` is only authoritative while something replays it on both paths
# that can make the resolver's copy stale: `start_services()` (the resolver is
# new and empty) and `save_full_config_prepared()` (the file just changed under
# a running resolver).
#
# Drop either replay and nothing fails loudly: the resolver keeps answering from
# whatever policy it still holds, and the divergence from state.json is only
# visible as a wrong answer.
#
# Enforced mechanically across `lifecycle.rs` and `config_tx.rs`:
#   1. `publish_policy_snapshot` calls `self.resolver.apply_policy_snapshot(`
#   2. `apply_overrides_and_zones` calls `self.publish_policy_snapshot(`
#   3. `start_services` calls `self.apply_overrides_and_zones(`
#   4. `save_full_config_prepared` builds `candidate_policy` via
#      `build_runtime_policy_snapshot` and invokes `self.publish_policy_snapshot(`
#
# Deliberately NOT enforced:
#   - that every return path replays. `start_services()` returns early when the
#     resolver is already running and reconciliation is not needed; which paths
#     need a replay is a control-flow property, not a source one.
#   - the atomic-publication half of the same invariant (ArcSwap in policy.rs).
#     That is a Rust-resolver-side property with its own subject.
set -u

LINT_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$LINT_DIR/lib/common.sh"

rule_begin "J19 policy replay" "replays it on every"

LIFECYCLE="$REPO_ROOT/rust-resolver/crates/macdns-agent/src/lifecycle.rs"
CONFIG_TX="$REPO_ROOT/rust-resolver/crates/macdns-agent/src/config_tx.rs"
require_file "$LIFECYCLE" || rule_end
require_file "$CONFIG_TX" || rule_end

J19_REGION="$LINT_TMP.region"
trap 'rm -f "$LINT_TMP" "$LINT_ERR" "$J19_REGION"' EXIT HUP INT TERM

# 1. `publish_policy_snapshot` still publishes into the resolver.
require_region_present "$LIFECYCLE" 'fn[ ]+publish_policy_snapshot[ ]*[(]' \
    'self[.]resolver[.]apply_policy_snapshot[ ]*[(]' \
    "publish_policy_snapshot no longer publishes a policy snapshot to the resolver"

# 2. `apply_overrides_and_zones` still delegates to `publish_policy_snapshot`.
require_region_present "$LIFECYCLE" 'fn[ ]+apply_overrides_and_zones[ ]*[(]' \
    'self[.]publish_policy_snapshot[ ]*[(]' \
    "apply_overrides_and_zones no longer publishes a policy snapshot"

# 3. Start replays: the resolver comes up empty, so state.json has to be
#    replayed into it before it answers.
require_region_present "$LIFECYCLE" 'fn[ ]+start_services[ ]*[(]' \
    'self[.]apply_overrides_and_zones[ ]*[(]' \
    "start_services no longer replays state.json overrides and zones into the resolver"

# 4. Save builds a candidate snapshot from `&accepted_config` and publishes
#    that exact variable (not `previous_policy` or another snapshot) into the
#    running resolver via `self.publish_policy_snapshot(...)`.
if ! region "$CONFIG_TX" 'fn[ ]+save_full_config_prepared[ ]*[(]' >"$J19_REGION"; then
    report "$CONFIG_TX" 0 "region /fn[ ]+save_full_config_prepared[ ]*[(]/ not found; the invariant's implementation moved"
else
    lint_awk -v subject="$CONFIG_TX" \
        -f "$AWKLIB" -f "$LINT_DIR/lib/J19-candidate-publish.awk" "$J19_REGION"
    report_stream "policy replay"
fi

rule_end
