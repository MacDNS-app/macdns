#!/bin/sh
# J16: the service lifecycle order:
#   start  ResolverModule.start() -> proxyEnable -> bypassDisable
#   stop   bypassEnable -> proxyDisable -> ResolverModule.stop()
#
# Out of order, the two halves fail in opposite directions: publishing readiness
# before the resolver is up points the provider at a dead listener, and tearing
# the resolver down before bypass is raised drops live queries on the floor.
#
# The Rust agent engine does not post the four signals inline. It hands an
# ordered list of readiness steps to `apply_proxy_readiness_actions`, so the
# order lives in two places and both are linted as source order:
#
#   1. lifecycle.rs: start_services() runs self.resolver.start() before the
#      start readiness actions, and stop_all_services() runs the stop readiness
#      actions before self.resolver.stop()
#   2. policies.rs: ProxyEnable before the bypass probe on start, and the
#      bypass probe before ProxyDisable on stop
#
# Sequencing a signal any other way inside those two functions is reported as an
# unrecognised shape rather than passed: a direct Darwin notification or
# `set_proxy_bypass_requested()` there is an ordering step this rule cannot
# order.
#
# Deliberately NOT enforced:
#   - runtime delivery order. Darwin notifications are unordered, asynchronous
#     hints (J14); only the source order of the calls is a static property.
#   - the other bypass paths (captive-portal fail-safe, forwarding transitions).
#     They are not service start/stop and are governed by their own invariants.
set -u

LINT_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$LINT_DIR/lib/common.sh"

rule_begin "J16 service lifecycle order" "Service start:"

LIFECYCLE="$REPO_ROOT/rust-resolver/crates/macdns-agent/src/lifecycle.rs"
POLICY="$REPO_ROOT/rust-resolver/crates/macdns-agent/src/policies.rs"
AGENT_FFI="$REPO_ROOT/rust-resolver/crates/macdns-resolver/src/agent_ffi.rs"
AGENT_SWIFT="$REPO_ROOT/Sources/MacDNSAgent/MacDNSAgent.swift"
require_file "$LIFECYCLE" || rule_end
require_file "$POLICY" || rule_end
require_file "$AGENT_FFI" || rule_end
require_file "$AGENT_SWIFT" || rule_end

J16_REGION="$LINT_TMP.region"
J16_REGION_LINE=0
trap 'rm -f "$LINT_TMP" "$LINT_ERR" "$J16_REGION"' EXIT HUP INT TERM

# j16_region <file> <start-ere> <opener> <closer> Loads a region for the checks
# below. Status 3 means the anchor no longer matches, which is a finding.
j16_region() {
    awk -v start_re="$2" -v opener="$3" -v closer="$4" \
        -f "$AWKLIB" -f "$LINT_DIR/lib/J16-region.awk" "$1" \
        >"$J16_REGION" 2>"$LINT_ERR"
    _jr_status=$?
    case "$_jr_status" in
        0 | 3) : >"$LINT_ERR" ;;
        *) rule_error "region scanner failed" ;;
    esac
    if [ "$_jr_status" -eq 3 ]; then
        report "$1" 0 "region /$2/ not found; the invariant's implementation moved"
        return 1
    fi
    J16_REGION_LINE=$(cut -f1 "$J16_REGION" | sed -n '1p')
    return 0
}

# j16_first <ere> Prints the line number of the first loaded region line whose
# code matches, or nothing when there is none.
j16_first() {
    lint_awk -v re="$1" '
        {
            _tab = index($0, "\t")
            if (substr($0, _tab + 1) ~ re) {
                print substr($0, 1, _tab - 1)
                exit
            }
        }
    ' "$J16_REGION"
    sed -n '1p' "$LINT_TMP"
}

# j16_require <file> <ere> <message>
j16_require() {
    if [ -z "$(j16_first "$2")" ]; then
        report "$1" "$J16_REGION_LINE" "$3"
    fi
}

# j16_require_joined <file> <ere> <message>
# Matches across line breaks inside the loaded region (e.g. formatted match arms).
j16_require_joined() {
    lint_awk -v re="$2" '
        {
            _tab = index($0, "\t")
            _buf = _buf " " substr($0, _tab + 1)
        }
        END {
            if (_buf ~ re) print "ok"
        }
    ' "$J16_REGION"
    if [ ! -s "$LINT_TMP" ]; then
        report "$1" "$J16_REGION_LINE" "$3"
    fi
}

# j16_order <file> <ere-first> <label-first> <ere-second> <label-second>
# Both steps must be present, and the first must precede the second.
j16_order() {
    _jo_a=$(j16_first "$2")
    _jo_b=$(j16_first "$4")
    if [ -z "$_jo_a" ]; then
        report "$1" "$J16_REGION_LINE" "$3 is missing from this lifecycle path"
    fi
    if [ -z "$_jo_b" ]; then
        report "$1" "$J16_REGION_LINE" "$5 is missing from this lifecycle path"
    fi
    if [ -n "$_jo_a" ] && [ -n "$_jo_b" ] && [ "$_jo_a" -ge "$_jo_b" ]; then
        report "$1" "$_jo_b" "lifecycle order violated: $5 must come after $3"
    fi
}

# j16_deny <file> <ere> <message>
j16_deny() {
    lint_awk -v re="$2" '
        {
            _tab = index($0, "\t")
            _code = substr($0, _tab + 1)
            if (_code ~ re) printf("%s\t%s\n", substr($0, 1, _tab - 1), _code)
        }
    ' "$J16_REGION"
    while IFS="$TAB" read -r _jd_line _jd_code; do
        [ -n "$_jd_line" ] || continue
        report "$1" "$_jd_line" "$3: $(trim "$_jd_code")"
    done <"$LINT_TMP"
}

# A signal posted straight from a lifecycle function bypasses the ordered action
# list, so this rule can no longer place it in the sequence.
INLINE_SIGNAL='DarwinNotificationKind::(ProxyEnable|ProxyDisable|BypassEnable|BypassDisable)|set_proxy_bypass_requested[ ]*[(]'

# 1. Start: the resolver is up before readiness is published.
if j16_region "$LIFECYCLE" 'fn[ ]+start_services[ ]*[(]' '{' '}'; then
    j16_order "$LIFECYCLE" \
        'self[.]resolver[.]start[ ]*[(]' 'self.resolver.start()' \
        'proxy_readiness_start_actions[ ]*[(]' 'the start readiness actions (proxyEnable, bypassDisable)'
    j16_require "$LIFECYCLE" 'apply_proxy_readiness_actions[ ]*[(]' \
        "start_services no longer publishes readiness through apply_proxy_readiness_actions"
    j16_deny "$LIFECYCLE" "$INLINE_SIGNAL" \
        "readiness signal posted inline in start_services instead of through the ordered action list"
    j16_deny "$LIFECYCLE" 'self[.]resolver[.]stop[ ]*[(]' \
        "resolver teardown inside the start path skips the bypassEnable/proxyDisable sequence"
fi

# 2. Stop: bypass is raised before the resolver goes away.
if j16_region "$LIFECYCLE" 'fn[ ]+stop_all_services[ ]*[(]' '{' '}'; then
    j16_order "$LIFECYCLE" \
        'proxy_readiness_stop_actions[ ]*[(]' 'the stop readiness actions (bypassEnable, proxyDisable)' \
        'self[.]resolver[.]stop[ ]*[(]' 'self.resolver.stop()'
    j16_require "$LIFECYCLE" 'apply_proxy_readiness_actions[ ]*[(]' \
        "stop_all_services no longer publishes readiness through apply_proxy_readiness_actions"
    j16_deny "$LIFECYCLE" "$INLINE_SIGNAL" \
        "readiness signal posted inline in stop_all_services instead of through the ordered action list"
    j16_deny "$LIFECYCLE" 'self[.]resolver[.]start[ ]*[(]' \
        "resolver start inside the stop path"
fi

# 3. The interpreter still implements every step it is handed. Without this the
#    ordered lists could keep their shape while the signals they name vanish.
if j16_region "$LIFECYCLE" 'fn[ ]+apply_proxy_readiness_actions[ ]*[(]' '{' '}'; then
    j16_require "$LIFECYCLE" 'DarwinNotificationKind::ProxyEnable' \
        "the readiness interpreter no longer posts proxyEnable"
    j16_require "$LIFECYCLE" 'DarwinNotificationKind::ProxyDisable' \
        "the readiness interpreter no longer posts proxyDisable"
    j16_require "$LIFECYCLE" 'DarwinNotificationKind::BypassEnable' \
        "the readiness interpreter no longer posts bypassEnable"
    j16_require "$LIFECYCLE" 'DarwinNotificationKind::BypassDisable' \
        "the readiness interpreter no longer posts bypassDisable"
    j16_require "$LIFECYCLE" 'set_proxy_bypass_requested[ ]*[(]' \
        "the readiness interpreter no longer publishes the resolver's bypass request"
    # Which of the two bypass signals `WakeBypassProbe` posts is decided by
    # whether the list also requests bypass. That mapping is what makes the
    # per-list order below mean proxyEnable -> bypassDisable / bypassEnable ->
    # proxyDisable, so it is anchored explicitly.
    j16_require "$LIFECYCLE" 'contains[ ]*[(][ ]*&ProxyReadinessAction::SetBypassRequested[ ]*[(]true[)][ ]*[)]' \
        "the bypass probe no longer chooses its signal from the list's bypass request"
fi

# 4. Start list: proxyEnable, then the bypass probe. The probe posts
#    bypassDisable only because the list does not request bypass, hence the
#    deny below.
if j16_region "$POLICY" 'fn[ ]+proxy_readiness_start_actions[ ]*[(]' '{' '}'; then
    j16_order "$POLICY" \
        'ProxyReadinessAction::NotifyProxyEnable' 'proxyEnable' \
        'ProxyReadinessAction::WakeBypassProbe' 'bypassDisable (the bypass probe)'
    j16_deny "$POLICY" 'SetBypassRequested[ ]*[(]true[)]' \
        "the start list requests bypass, so its probe would post bypassEnable and the resolver would never intercept"
fi

# j16_swift_case <file> <kind> <call-ere> <message>
j16_swift_case() {
    lint_awk -v kind="$2" -v call_re="$3" \
        -f "$AWKLIB" -f "$LINT_DIR/lib/J16-swift-case.awk" "$J16_REGION"
    if [ ! -s "$LINT_TMP" ]; then
        report "$1" "$J16_REGION_LINE" "$4"
    fi
}

# 5. Stop list: bypass requested, the probe raises bypassEnable, then
#    proxyDisable.
if j16_region "$POLICY" 'fn[ ]+proxy_readiness_stop_actions[ ]*[(]' '{' '}'; then
    j16_order "$POLICY" \
        'SetBypassRequested[ ]*[(]true[)]' 'the bypass request' \
        'ProxyReadinessAction::WakeBypassProbe' 'bypassEnable (the bypass probe)'
    j16_order "$POLICY" \
        'ProxyReadinessAction::WakeBypassProbe' 'bypassEnable (the bypass probe)' \
        'ProxyReadinessAction::NotifyProxyDisable' 'proxyDisable'
fi

# 6. Rust FFI bridge: agent_ffi.rs must map all four readiness
#    DarwinNotificationKind variants to their exact wire strings and send them
#    in the outgoing host callback JSON under `"op": "post_darwin_notification"`
#    and `"kind": <var>`.
if j16_region "$AGENT_FFI" 'fn[ ]+post_darwin_notification[ ]*[(]' '{' '}'; then
    j16_require_joined "$AGENT_FFI" \
        '(^|[^A-Za-z0-9_|])[ \t]*DarwinNotificationKind::ProxyEnable[ \t]*=>[ \t]*"proxy_enable"([ \t]*[,}]|$)' \
        'agent_ffi.rs post_darwin_notification no longer maps DarwinNotificationKind::ProxyEnable => "proxy_enable"'
    j16_require_joined "$AGENT_FFI" \
        '(^|[^A-Za-z0-9_|])[ \t]*DarwinNotificationKind::ProxyDisable[ \t]*=>[ \t]*"proxy_disable"([ \t]*[,}]|$)' \
        'agent_ffi.rs post_darwin_notification no longer maps DarwinNotificationKind::ProxyDisable => "proxy_disable"'
    j16_require_joined "$AGENT_FFI" \
        '(^|[^A-Za-z0-9_|])[ \t]*DarwinNotificationKind::BypassEnable[ \t]*=>[ \t]*"bypass_enable"([ \t]*[,}]|$)' \
        'agent_ffi.rs post_darwin_notification no longer maps DarwinNotificationKind::BypassEnable => "bypass_enable"'
    j16_require_joined "$AGENT_FFI" \
        '(^|[^A-Za-z0-9_|])[ \t]*DarwinNotificationKind::BypassDisable[ \t]*=>[ \t]*"bypass_disable"([ \t]*[,}]|$)' \
        'agent_ffi.rs post_darwin_notification no longer maps DarwinNotificationKind::BypassDisable => "bypass_disable"'
    lint_awk -v subject="$AGENT_FFI" \
        -f "$AWKLIB" -f "$LINT_DIR/lib/J16-rust-post-darwin.awk" "$J16_REGION"
    report_stream "Rust FFI post_darwin_notification payload"
fi

# 7. Host callback dispatch: MacDNSAgent.swift must dispatch all four readiness
#    Darwin notifications emitted by Rust to their corresponding notify*() calls.
if j16_region "$AGENT_SWIFT" 'case[ ]+"post_darwin_notification"[ ]*:' '{' '}'; then
    j16_swift_case "$AGENT_SWIFT" "proxy_enable" \
        '(^|[^A-Za-z0-9_])notifyProxyEnable[ \t]*[(][ \t]*[)]' \
        'post_darwin_notification case "proxy_enable" no longer calls notifyProxyEnable()'
    j16_swift_case "$AGENT_SWIFT" "proxy_disable" \
        '(^|[^A-Za-z0-9_])notifyProxyDisable[ \t]*[(][ \t]*[)]' \
        'post_darwin_notification case "proxy_disable" no longer calls notifyProxyDisable()'
    j16_swift_case "$AGENT_SWIFT" "bypass_enable" \
        '(^|[^A-Za-z0-9_])notifyBypassEnable[ \t]*[(][ \t]*[)]' \
        'post_darwin_notification case "bypass_enable" no longer calls notifyBypassEnable()'
    j16_swift_case "$AGENT_SWIFT" "bypass_disable" \
        '(^|[^A-Za-z0-9_])notifyBypassDisable[ \t]*[(][ \t]*[)]' \
        'post_darwin_notification case "bypass_disable" no longer calls notifyBypassDisable()'
fi

rule_end
