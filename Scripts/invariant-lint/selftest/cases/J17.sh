# J17 — a lifecycle transition flag set to `true` must be cleared on every exit
# path: by a function-scoped `defer` in Swift and by a function-scoped
# `LifecycleTransitionGuard` RAII guard in Rust (`lifecycle.rs`).

AGENT=Sources/MacDNSAgent/MacDNSAgent.swift
BOUNCE=Sources/MacDNSAgent/Services/ProxyBounceCoordinator.swift
LIFECYCLE=rust-resolver/crates/macdns-agent/src/lifecycle.rs
AGENT_FFI=rust-resolver/crates/macdns-resolver/src/agent_ffi.rs

# j17_bounce <defer-line> — a second Swift agent file carrying its own
# transition guard, to prove the Swift check scopes itself to the agent target
# rather than to a list of files it already knows about.
j17_bounce() {
    put "$BOUNCE" 'import Foundation'
    add "$BOUNCE" 'final class ProxyBounceCoordinator {'
    add "$BOUNCE" '    private let lock = NSLock()'
    add "$BOUNCE" '    private var isBouncingProxy = false'
    add "$BOUNCE" ''
    add "$BOUNCE" '    func bounce() -> Bool {'
    add "$BOUNCE" '        lock.withLock { isBouncingProxy = true }'
    add "$BOUNCE" "$1"
    add "$BOUNCE" '        guard reconnect() else { return false }'
    add "$BOUNCE" '        return true'
    add "$BOUNCE" '    }'
    add "$BOUNCE" ''
    add "$BOUNCE" '    private func reconnect() -> Bool { true }'
    add "$BOUNCE" '}'
}

begin "J17 is green on the compliant fixture"
expect J17 ok

begin "J17 fails when the invariant leaves AGENTS.md"
drop AGENTS.md 'defer { flag = false }'
expect J17 fail "no longer in AGENTS.md"

# --- Swift transition-flag checks --------------------------------------------

begin "J17 catches a Swift transition guard raised without a defer reset"
swap "$AGENT" 'finishLifecycleTransition { isPreparingCaptiveResolver = false }' \
    '            finishLifecycleTransition { }'
expect J17 fail "isPreparingCaptiveResolver"

begin "J17 does not accept a Swift reset written only in a log string"
swap "$AGENT" 'finishLifecycleTransition { isPreparingCaptiveResolver = false }' \
    '            AgentLogger.shared.debug("isPreparingCaptiveResolver = false")'
expect J17 fail "isPreparingCaptiveResolver"

begin "J17 ignores a Swift true assignment written only in a log string"
j17_bounce '        AgentLogger.shared.debug("bouncing")'
swap "$BOUNCE" 'lock.withLock { isBouncingProxy = true }' \
    '        AgentLogger.shared.debug("isBouncingProxy = true")'
expect J17 ok

# The reset may sit anywhere inside the defer body, including inside a closure
# the defer hands to a lock helper.
begin "J17 accepts a Swift reset nested inside the defer body"
swap "$AGENT" 'finishLifecycleTransition { isPreparingCaptiveResolver = false }' \
    '            finishLifecycleTransition { lifecycleLock.withLock { isPreparingCaptiveResolver = false } }'
expect J17 ok

begin "J17 accepts a new Swift agent guard that defers its reset"
j17_bounce '        defer { lock.withLock { isBouncingProxy = false } }'
expect J17 ok

begin "J17 catches a new Swift agent guard that never resets"
j17_bounce '        AgentLogger.shared.debug("bouncing")'
expect J17 fail "isBouncingProxy"

# A defer inside a closure fires when the closure returns, not when the function
# does, so it does not protect the early returns that follow it.
begin "J17 catches a Swift reset deferred inside a closure instead of the function"
j17_bounce '        lock.withLock { defer { isBouncingProxy = false } }'
expect J17 fail "isBouncingProxy"

# Mode flags are excluded by shape, not by an exemption list: the same
# assignment becomes a finding as soon as the flag is named like a transition
# guard.
begin "J17 catches a renamed Swift mode flag that now reads as a transition guard"
swap "$AGENT" 'private var isInForwardingMode = false' \
    '    private var isEnteringForwarding = false'
swap "$AGENT" 'isInForwardingMode = true' \
    '            isEnteringForwarding = true'
expect J17 fail "isEnteringForwarding"

begin "J17 catches a Swift flag raised outside any function body"
put Sources/MacDNSAgent/Services/GlobalGate.swift 'var isSyncingLists = false'
add Sources/MacDNSAgent/Services/GlobalGate.swift \
    'let primed = { () -> Bool in isSyncingLists = true; return true }()'
expect J17 fail "outside any function body"

begin "J17 fails when a declared Swift transition guard stops being raised"
drop "$AGENT" 'isPreparingCaptiveResolver = true'
expect J17 fail "declared but never set true"

# Once Slice 3C moves `isPreparingCaptiveResolver` to Rust, Swift will have
# zero transition flags while Rust still verifies all three non-vacuously.
begin "J17 permits zero Swift transition flags when Rust guards are verified"
drop "$AGENT" 'private var isPreparingCaptiveResolver = false'
expect J17 ok

# --- Rust RAII LifecycleTransitionGuard checks -------------------------------

begin "J17 fails when LifecycleState drops a transition flag"
drop "$LIFECYCLE" 'pub is_starting_services: bool,'
expect J17 fail "LifecycleState no longer declares is_starting_services: bool"

begin "J17 catches Drop missing a flag reset"
drop "$LIFECYCLE" 'LifecycleFlag::Stopping => state.is_stopping_services = false,'
expect J17 fail "impl Drop for LifecycleTransitionGuard no longer resets is_stopping_services = false"

begin "J17 does not accept a Drop reset written only in a log string"
swap "$LIFECYCLE" 'LifecycleFlag::Starting => state.is_starting_services = false,' \
    '                LifecycleFlag::Starting => log::debug!("is_starting_services = false"),'
expect J17 fail "impl Drop for LifecycleTransitionGuard no longer resets is_starting_services = false"

begin "J17 catches Drop swapping Starting and Stopping reset targets"
swap "$LIFECYCLE" 'LifecycleFlag::Starting => state.is_starting_services = false,' \
    '                LifecycleFlag::Starting => state.is_stopping_services = false,'
swap "$LIFECYCLE" 'LifecycleFlag::Stopping => state.is_stopping_services = false,' \
    '                LifecycleFlag::Stopping => state.is_starting_services = false,'
expect J17 fail "LifecycleFlag::Starting arm touches another transition flag"

begin "J17 catches Drop resetting another flag alongside its own"
swap "$LIFECYCLE" 'LifecycleFlag::Starting => state.is_starting_services = false,' \
    '                LifecycleFlag::Starting => { state.is_starting_services = false; state.is_stopping_services = false; },'
expect J17 fail "LifecycleFlag::Starting arm touches another transition flag"

begin "J17 catches Drop using a match guard before a variant arm"
swap "$LIFECYCLE" 'LifecycleFlag::Starting => state.is_starting_services = false,' \
    '                LifecycleFlag::Starting if state.is_stopping_services => (),\n                LifecycleFlag::Starting => state.is_starting_services = false,'
expect J17 fail "match self.flag must not use match guards"

begin "J17 catches Drop missing notify_all()"
drop "$LIFECYCLE" 'self.cv.notify_all();'
expect J17 fail "impl Drop for LifecycleTransitionGuard no longer calls notify_all()"

begin "J17 catches a Rust transition flag set true without LifecycleTransitionGuard::new"
swap_after "$LIFECYCLE" 'pub fn start_services(' \
    'let _start_guard = LifecycleTransitionGuard::new(' \
    '        let _start_guard = ('
expect J17 fail "is_starting_services is set true with no function-scoped LifecycleTransitionGuard::new"

begin "J17 catches a Rust guard discarded immediately via wildcard"
swap_after "$LIFECYCLE" 'pub fn stop_all_services(' \
    'let _stop_guard = LifecycleTransitionGuard::new(' \
    '        let _ = LifecycleTransitionGuard::new('
expect J17 fail "is_stopping_services is set true with no function-scoped LifecycleTransitionGuard::new"

begin "J17 catches a Rust guard constructed with the wrong LifecycleFlag variant"
swap_after "$LIFECYCLE" 'pub fn begin_restore_if_enabled(' \
    'LifecycleFlag::Restoring,' \
    '            LifecycleFlag::Starting,'
expect J17 fail "is_restoring_services is set true with no function-scoped LifecycleTransitionGuard::new(..., LifecycleFlag::Restoring)"

begin "J17 catches a Rust guard scoped inside an inner block instead of the function"
swap_after "$LIFECYCLE" 'pub fn start_services(' \
    'let _start_guard = LifecycleTransitionGuard::new(' \
    '        { let _start_guard = LifecycleTransitionGuard::new('
swap_after "$LIFECYCLE" 'pub fn start_services(' \
    '        );' \
    '        ); }'
expect J17 fail "is_starting_services is set true with no function-scoped LifecycleTransitionGuard::new"

begin "J17 catches finish_restore_after_license_check dropping its Restoring guard"
swap_after "$LIFECYCLE" 'pub fn finish_restore_after_license_check(' \
    'let _restore_guard = LifecycleTransitionGuard::new(' \
    '        let _restore_guard = ('
expect J17 fail "finish_restore_after_license_check receives disarmed LifecycleFlag::Restoring ownership"

begin "J17 catches finish_restore_after_license_check discarding its Restoring guard via wildcard"
swap_after "$LIFECYCLE" 'pub fn finish_restore_after_license_check(' \
    'let _restore_guard = LifecycleTransitionGuard::new(' \
    '        let _ = LifecycleTransitionGuard::new('
expect J17 fail "finish_restore_after_license_check receives disarmed LifecycleFlag::Restoring ownership"

begin "J17 catches disarmed Restoring guard when finish_restore_after_license_check vanishes"
swap "$LIFECYCLE" 'pub fn finish_restore_after_license_check(' \
    '    pub fn complete_restore('
expect J17 fail "finish_restore_after_license_check was not found"

begin "J17 catches abort_restore dropping its Restoring guard"
swap_after "$LIFECYCLE" 'pub fn abort_restore(' \
    'let _restore_guard = LifecycleTransitionGuard::new(' \
    '        let _restore_guard = ('
expect J17 fail "abort_restore receives disarmed LifecycleFlag::Restoring ownership"

begin "J17 catches abort_restore discarding its Restoring guard via wildcard"
swap_after "$LIFECYCLE" 'pub fn abort_restore(' \
    'let _restore_guard = LifecycleTransitionGuard::new(' \
    '        let _ = LifecycleTransitionGuard::new('
expect J17 fail "abort_restore receives disarmed LifecycleFlag::Restoring ownership"

begin "J17 catches abort_restore manually clearing is_restoring_services without a guard"
swap_after "$LIFECYCLE" 'pub fn abort_restore(' \
    'let _restore_guard = LifecycleTransitionGuard::new(' \
    '        let _ = (state.is_restoring_services = false, self.lifecycle_cv.notify_all(),'
expect J17 fail "abort_restore receives disarmed LifecycleFlag::Restoring ownership"

begin "J17 catches agent_ffi.rs dropping engine.abort_restore() from engine_abort_restore"
drop "$AGENT_FFI" 'engine.abort_restore();'
expect J17 fail "engine_abort_restore arm no longer calls .abort_restore()"

begin "J17 catches agent_ffi.rs mutating is_restoring_services inline in engine_abort_restore"
swap "$AGENT_FFI" 'engine.abort_restore();' \
    '            state.is_restoring_services = false;'
expect J17 fail "touches is_restoring_services inline"

begin "J17 fails when engine_abort_restore arm is removed from agent_ffi.rs"
swap "$AGENT_FFI" '"engine_abort_restore" => {' \
    '        "engine_cancel_restore" => {'
expect J17 fail "not found; the FFI abort_restore bridge moved"

begin "J17 fails when Rust transition flags stop being raised"
drop "$LIFECYCLE" 'state.is_starting_services = true;'
drop "$LIFECYCLE" 'state.is_stopping_services = true;'
drop "$LIFECYCLE" 'state.is_restoring_services = true;'
expect J17 fail "Rust lifecycle transition flags are declared but never set true"

begin "J17 fails when lifecycle.rs is missing"
unlink "$LIFECYCLE"
expect J17 fail "expected file is missing"

# Both halves run awk scanners, so a crash there must surface as an internal
# error rather than as a finding or a silent pass.
begin "J17 reports a crashed scanner as an error, never as a finding"
broken=$(clone_lint broken-awk-j17)
printf '\nfunction il_reserved(s, close) { return s }\n' >>"$broken/lib/awklib.awk"
expect_in "$broken" J17 error "scanner failed" "FAIL"
