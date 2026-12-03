# J15 — protection status is decided by the core from the agent's reported
# interception state, never guessed from NEDNSProxyManager.isEnabled.

VIEW=Sources/MacDNS/Views/GeneralTabView.swift
VIEWMODEL=Sources/MacDNS/ViewModels/AppViewModel.swift
PRESENTATION=Sources/MacDNS/ViewModels/RuntimeStatePresentationPolicy.swift
STATUS=Sources/Shared/ProtectionStatus.swift
CORE=rust-resolver/crates/macdns-agent/src/protection_status.rs

begin "J15 fails when the invariant leaves AGENTS.md"
drop AGENTS.md 'never guess'
expect J15 fail "no longer in AGENTS.md"

begin "J15 catches protection wording outside the policy"
add "$VIEW" 'Text("Protection Active")'
expect J15 fail "protection status wording outside ProtectionStatusPolicy"

# The allowlist is per line and keyed on the flag being rendered, so the
# system-extension activation label stays legal while a hardcoded protection
# label does not.
begin "J15 does not flag the system-extension activation label"
add "$VIEW" 'Text(extensionActive ? "Active" : "Off")'
expect J15 ok

begin "J15 catches the App reading the interception state itself"
add "$VIEWMODEL" 'let active = snapshot.proxyInterceptionState == "intercepting"'
expect J15 fail "interception read outside the core's protection_status"

begin "J15 catches interception derived from an isEnabled flag"
add "$VIEWMODEL" 'let intercepting = manager.isEnabled'
expect J15 fail "interception derived from an isEnabled flag"

begin "J15 catches the App composing its own status message"
swap "$VIEWMODEL" 'statusMessage = ProtectionStatusPolicy.statusMessage(for: protectionStatus)' \
    '        statusMessage = "Protection Off"'
expect J15 fail "no longer takes its status message from the policy"

begin "J15 fails when the presentation policy stops passing the reported state"
drop "$PRESENTATION" 'proxyInterceptionState'
expect J15 fail "no longer passes the agent's reported interception state"

begin "J15 fails when an unreadable snapshot stops passing no interception state"
drop "$PRESENTATION" 'provider: .unreadable'
expect J15 fail "no longer passes an unreadable snapshot as no interception state"

begin "J15 fails when the App stops passing the interception state to the core"
drop "$STATUS" '"proxy_interception_state"'
expect J15 fail "no longer passes the interception state to the core"

begin "J15 fails when the core stops reading an unknown state as unknown"
swap "$CORE" '_ => Self::Unknown,' '            _ => Self::Intercepting,'
expect J15 fail "no longer reads an absent or newer interception state as unknown"

begin "J15 fails when the active status no longer comes from the intercepting state"
swap "$CORE" 'ProviderState::Intercepting => ProtectionStatus::Active,' \
    '        ProviderState::Intercepting => ProtectionStatus::ProviderUnknown,'
expect J15 fail "no longer derives the active status from the intercepting state"
