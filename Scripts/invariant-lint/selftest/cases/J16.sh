# J16 — the service lifecycle order:
#   start  ResolverModule.start() -> proxyEnable -> bypassDisable
#   stop   bypassEnable -> proxyDisable -> ResolverModule.stop()
#
# The order lives in two Rust files: `lifecycle.rs` orders the resolver against
# the readiness action list, and `policies.rs` orders the signals inside each
# list. Both halves get a red case, because breaking either one breaks the
# invariant while leaving the other looking correct.

LIFECYCLE=rust-resolver/crates/macdns-agent/src/lifecycle.rs
POLICY=rust-resolver/crates/macdns-agent/src/policies.rs
AGENT_FFI=rust-resolver/crates/macdns-resolver/src/agent_ffi.rs
AGENT_SWIFT=Sources/MacDNSAgent/MacDNSAgent.swift

begin "J16 is green on the compliant fixture"
expect J16 ok

begin "J16 fails when the invariant leaves AGENTS.md"
drop AGENTS.md 'Service start:'
expect J16 fail "no longer in AGENTS.md"

# --- the lifecycle half: resolver vs. readiness ------------------------------

begin "J16 catches readiness published before the resolver is up"
swap "$LIFECYCLE" 'log::debug!("Starting services");' \
    '        let _ = self.apply_proxy_readiness_actions(&policies::proxy_readiness_start_actions(keep_proxy_bypass));'
expect J16 fail "the start readiness actions (proxyEnable, bypassDisable) must come after self.resolver.start()"

begin "J16 catches the resolver torn down before bypass is raised"
swap "$LIFECYCLE" 'log::debug!("Stopping services");' \
    '        let _ = self.resolver.stop(force, None);'
expect J16 fail "self.resolver.stop() must come after the stop readiness actions"

begin "J16 catches a start path that never publishes readiness"
drop "$LIFECYCLE" 'proxy_readiness_start_actions('
expect J16 fail "the start readiness actions (proxyEnable, bypassDisable) is missing"

begin "J16 catches a start path that drops apply_proxy_readiness_actions"
swap_after "$LIFECYCLE" 'pub fn start_services(' \
    'if !self.apply_proxy_readiness_actions(&policies::proxy_readiness_start_actions(' \
    '        let _ = policies::proxy_readiness_start_actions('
swap_after "$LIFECYCLE" 'pub fn start_services(' \
    '        )) {' \
    '        ); if false {'
expect J16 fail "start_services no longer publishes readiness through apply_proxy_readiness_actions"

# A signal posted straight from a lifecycle function is an ordering step this
# rule cannot place, so it is reported rather than passed.
begin "J16 catches a bypass signal posted inline in the start path"
swap "$LIFECYCLE" 'log::debug!("Starting services");' \
    '        self.host.post_darwin_notification(DarwinNotificationKind::BypassDisable);'
expect J16 fail "readiness signal posted inline in start_services"

begin "J16 catches resolver teardown directly inside start_services"
swap "$LIFECYCLE" 'log::debug!("Starting services");' \
    '        let _ = self.resolver.stop(false, None);'
expect J16 fail "resolver teardown inside the start path"

begin "J16 catches a bypass request posted inline in the stop path"
swap "$LIFECYCLE" 'log::debug!("Stopping services");' \
    '        let _ = self.resolver.set_proxy_bypass_requested(true);'
expect J16 fail "readiness signal posted inline in stop_all_services"

begin "J16 catches resolver start inside the stop path"
swap "$LIFECYCLE" 'log::debug!("Stopping services");' \
    '        let _ = self.resolver.start(5335, &options);'
expect J16 fail "resolver start inside the stop path"

begin "J16 fails when start_services is renamed out from under it"
swap "$LIFECYCLE" 'pub fn start_services(&self, keep_proxy_bypass: bool) -> bool {' \
    '    pub fn begin_services(&self, keep_proxy_bypass: bool) -> bool {'
expect J16 fail "not found; the invariant's implementation moved"

# --- the interpreter: the mapping the ordered lists rely on ------------------

begin "J16 catches the interpreter losing the BypassDisable signal"
swap_after "$LIFECYCLE" 'fn apply_proxy_readiness_actions' \
    'DarwinNotificationKind::BypassDisable' \
    '                            log::debug!("no bypass signal");'
expect J16 fail "no longer posts bypassDisable"

begin "J16 catches the interpreter losing set_proxy_bypass_requested"
swap_after "$LIFECYCLE" 'fn apply_proxy_readiness_actions' \
    'if !self.resolver.set_proxy_bypass_requested(requested) {' \
    '                    if !requested {'
expect J16 fail "no longer publishes the resolver's bypass request"

begin "J16 catches the bypass probe no longer choosing from the list"
swap "$LIFECYCLE" 'if actions.contains(&ProxyReadinessAction::SetBypassRequested(true)) {' \
    '                    if force_bypass {'
expect J16 fail "no longer chooses its signal from the list's bypass request"

# --- the policy half: signal order inside each list --------------------------

begin "J16 catches bypassDisable published before proxyEnable"
swap_after "$POLICY" 'fn proxy_readiness_start_actions' 'ProxyReadinessAction::WakeBypassProbe,' \
    '        ProxyReadinessAction::NotifyProxyEnable,'
swap_after "$POLICY" 'fn proxy_readiness_start_actions' 'ProxyReadinessAction::NotifyProxyEnable,' \
    '        ProxyReadinessAction::WakeBypassProbe,'
expect J16 fail "bypassDisable (the bypass probe) must come after proxyEnable"

begin "J16 catches proxyDisable published before bypassEnable"
swap_after "$POLICY" 'fn proxy_readiness_stop_actions' 'ProxyReadinessAction::NotifyProxyDisable,' \
    '        ProxyReadinessAction::WakeBypassProbe,'
swap_after "$POLICY" 'fn proxy_readiness_stop_actions' 'ProxyReadinessAction::WakeBypassProbe,' \
    '        ProxyReadinessAction::NotifyProxyDisable,'
expect J16 fail "proxyDisable must come after bypassEnable (the bypass probe)"

# `WakeBypassProbe` posts BypassEnable whenever its list also requests bypass,
# so a start list that requests bypass never lifts it — the start sequence would
# end in BypassEnable instead of BypassDisable.
begin "J16 catches a start list whose probe would raise bypass instead of lifting it"
swap_after "$POLICY" 'fn proxy_readiness_start_actions' 'ProxyReadinessAction::SetBypassRequested(keep_proxy_bypass),' \
    '        ProxyReadinessAction::SetBypassRequested(true),'
expect J16 fail "the start list requests bypass"

begin "J16 catches a stop list that stops requesting bypass"
swap_after "$POLICY" 'fn proxy_readiness_stop_actions' 'ProxyReadinessAction::SetBypassRequested(true),' \
    '        ProxyReadinessAction::SetBypassRequested(false),'
expect J16 fail "the bypass request is missing"

begin "J16 fails when the readiness policy file is gone"
unlink "$POLICY"
expect J16 fail "expected file is missing"

# --- the Rust FFI bridge: post_darwin_notification wire strings --------------

begin "J16 catches agent_ffi.rs mapping ProxyDisable to the wrong wire string"
swap "$AGENT_FFI" 'DarwinNotificationKind::ProxyDisable => "proxy_disable",' \
    '            DarwinNotificationKind::ProxyDisable => "proxy_enable",'
expect J16 fail 'agent_ffi.rs post_darwin_notification no longer maps DarwinNotificationKind::ProxyDisable => "proxy_disable"'

begin "J16 catches agent_ffi.rs sending the wrong JSON field name in post_darwin_notification"
swap "$AGENT_FFI" '"kind": kind_str,' \
    '            "name": kind_str,'
expect J16 fail 'post_darwin_notification host callback JSON no longer sends "kind": kind_str'

begin "J16 catches agent_ffi.rs sending a hardcoded literal for kind in post_darwin_notification"
swap "$AGENT_FFI" '"kind": kind_str,' \
    '            "kind": "proxy_enable",'
expect J16 fail 'post_darwin_notification host callback JSON no longer sends "kind": kind_str'

begin "J16 catches agent_ffi.rs nesting kind inside a payload object in post_darwin_notification"
swap "$AGENT_FFI" '"kind": kind_str,' \
    '            "payload": { "kind": kind_str },'
expect J16 fail 'post_darwin_notification host callback JSON no longer sends "kind": kind_str'

begin "J16 catches agent_ffi.rs sending the wrong op in post_darwin_notification"
swap "$AGENT_FFI" '"op": "post_darwin_notification",' \
    '            "op": "other",'
expect J16 fail 'post_darwin_notification host callback JSON no longer sends "op": "post_darwin_notification"'

begin "J16 follows a renamed wire-string variable in post_darwin_notification"
swap "$AGENT_FFI" 'let kind_str = match kind {' \
    '        let wire_kind = match kind {'
swap "$AGENT_FFI" '"kind": kind_str,' \
    '            "kind": wire_kind,'
expect J16 ok

begin "J16 fails when agent_ffi.rs post_darwin_notification is missing"
swap "$AGENT_FFI" 'fn post_darwin_notification(&self, kind: DarwinNotificationKind) {' \
    '    fn emit_notification(&self, kind: DarwinNotificationKind) {'
expect J16 fail "not found; the invariant's implementation moved"

# --- the Swift host dispatch: post_darwin_notification -----------------------

begin "J16 catches Swift host dispatch dropping notifyProxyDisable"
swap_after "$AGENT_SWIFT" 'case "proxy_disable":' \
    'notifyProxyDisable()' \
    '                break'
expect J16 fail 'post_darwin_notification case "proxy_disable" no longer calls notifyProxyDisable()'

begin "J16 catches Swift host dispatch calling the wrong notify method for proxy_disable"
swap_after "$AGENT_SWIFT" 'case "proxy_disable":' \
    'notifyProxyDisable()' \
    '                notifyProxyEnable()'
expect J16 fail 'post_darwin_notification case "proxy_disable" no longer calls notifyProxyDisable()'

begin "J16 fails when post_darwin_notification host dispatch is missing"
drop "$AGENT_SWIFT" 'case "post_darwin_notification":'
expect J16 fail "not found; the invariant's implementation moved"

# Both halves of J16 read their regions through awk, so a crashed scanner must
# surface as an internal error rather than as findings assembled from its empty
# output — an ordering check on nothing would otherwise report every step as
# missing.
begin "J16 reports a crashed scanner as an error, never as a finding"
broken=$(clone_lint broken-awk-j16)
printf '\nfunction il_reserved(s, close) { return s }\n' >>"$broken/lib/awklib.awk"
expect_in "$broken" J16 error "region scanner failed" "FAIL"
