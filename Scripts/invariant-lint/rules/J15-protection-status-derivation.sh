#!/bin/sh
# J15: provider interception state reaches the App only inside the agent's
# runtime snapshot; when the provider cannot be queried the agent reports
# `unknown`. Never guess `intercepting` from `NEDNSProxyManager.isEnabled`.
#
# The core decides the protection status (`protection_status` of
# `dns_agent_eval_json`, `macdns-agent/src/protection_status.rs`). The App
# passes the snapshot through as reported and owns only the words and icons
# (`ProtectionStatusPolicy`). Enforced mechanically as six properties:
#   1. the "Active" wording exists only in ProtectionStatusPolicy
#   2. no App or Shared Swift reads the interception state itself
#   3. no line derives interception from an `isEnabled` flag
#   4. the App's status message is assigned from the policy, not composed locally
#   5. the App passes the snapshot's interception state to the core, and null
#      when it holds no readable snapshot
#   6. positive anchors in the core: an unknown or newer state reads as
#      unknown, and only intercepting derives the active status
set -u

LINT_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$LINT_DIR/lib/common.sh"

rule_begin "J15 protection status derivation" "never guess"

POLICY="$REPO_ROOT/Sources/Shared/ProtectionStatusPolicy.swift"
STATUS="$REPO_ROOT/Sources/Shared/ProtectionStatus.swift"
PRESENTATION="$REPO_ROOT/Sources/MacDNS/ViewModels/RuntimeStatePresentationPolicy.swift"
VIEWMODEL="$REPO_ROOT/Sources/MacDNS/ViewModels/AppViewModel.swift"
CORE="$REPO_ROOT/rust-resolver/crates/macdns-agent/src/protection_status.rs"
require_file "$POLICY" || rule_end
require_file "$STATUS" || rule_end
require_file "$PRESENTATION" || rule_end
require_file "$VIEWMODEL" || rule_end
require_file "$CORE" || rule_end

SWIFT=$(swift_files "$REPO_ROOT/Sources")
assert_plain_paths "$SWIFT"

# 1. Only the policy may spell the active state.
#
# Allowlist, one entry:
#   extensionActive  OverviewSection's system-extension activation label
#                    ("Active" for the installed sysext while the DNS Proxy is on),
#                    which is not protection status. Keyed on `extensionActive`,
#                    the flag and the health row case that render it.
lint_awk -v re='"Active"|"Protection Active"' \
    -v allow='extensionActive' \
    -v skip='/ProtectionStatusPolicy[.]swift$' \
    -f "$AWKLIB" -f "$GREP_CODE_AWK" $SWIFT
report_stream "protection status wording outside ProtectionStatusPolicy"

# 2. The App and Shared never read the provider's wire state themselves: they
# pass it to the core. The extension and the Agent produce it, so they are
# out of scope.
#
# Allowlist, one file:
#   RuntimeStateRefreshRetryPolicy  decides only when to read the snapshot
#                                   again (refresh cadence stays Swift); it
#                                   never shows or derives a status.
APP_SWIFT=$(swift_files "$REPO_ROOT/Sources/MacDNS" "$REPO_ROOT/Sources/Shared")
assert_plain_paths "$APP_SWIFT"
lint_awk -v re='"intercepting"' \
    -v skip='/RuntimeStateRefreshRetryPolicy[.]swift$' \
    -f "$AWKLIB" -f "$GREP_CODE_AWK" $APP_SWIFT
report_stream "interception read outside the core's protection_status"

# 3. `isEnabled` describes user intent, never observed interception.
lint_awk -v re='isEnabled' -v also='intercept' \
    -f "$AWKLIB" -f "$GREP_CODE_AWK" $SWIFT
report_stream "interception derived from an isEnabled flag"

# 4. The App takes its status message from the policy over the core's status.
require_present "$VIEWMODEL" 'statusMessage[ ]*=[ ]*ProtectionStatusPolicy[.]statusMessage[(]for:[ ]*protectionStatus[)]' \
    "the App no longer takes its status message from the policy"

# 5. The snapshot reaches the core as reported, and an unreadable one as null.
require_present "$PRESENTATION" 'proxyInterceptionState' \
    "the presentation policy no longer passes the agent's reported interception state"
require_present "$PRESENTATION" 'provider:[ ]*[.]unreadable' \
    "the presentation policy no longer passes an unreadable snapshot as no interception state"
require_present "$STATUS" '"proxy_interception_state":[ ]*input[.]provider[.]interceptionState[ ]*[?][?][ ]*NSNull[(][)]' \
    "the App no longer passes the interception state to the core, null when absent"

# 6. Positive anchors in the core.
require_present "$CORE" 'Some[(]"intercepting"[)][ ]*=>[ ]*Self::Intercepting' \
    "the core no longer reads the snapshot's intercepting state"
if ! lint_awk_test '
        /fn from_snapshot/                       { armed = 1 }
        armed && /_[ ]*=>[ ]*Self::Unknown/      { found = 1 }
        armed && /^    }/                        { armed = 0 }
        END { exit(found ? 0 : 1) }
    ' "$CORE"; then
    report "$CORE" 1 "the core no longer reads an absent or newer interception state as unknown"
fi
require_present "$CORE" 'ProviderState::Intercepting[ ]*=>[ ]*ProtectionStatus::Active' \
    "the core no longer derives the active status from the intercepting state"

rule_end
