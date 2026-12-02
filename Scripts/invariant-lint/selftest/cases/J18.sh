# J18 — agent-originated external network work is gated by NetworkReadyGate.
#
# All agent-originated external network work (scheduled update checks, blocklist
# scheduler start, blocklist force refresh) lives inside pure-Rust `macdns-agent`
# behind `NetworkReadyGate`, and Swift `MacDNSAgent` must never bypass that gate
# or open its own `URLSession` outside `MacOSURLSessionTransport.swift`.

AGENT_MAIN=Sources/MacDNSAgent/MacDNSAgent.swift
LIFECYCLE=rust-resolver/crates/macdns-agent/src/lifecycle.rs
BLOCKLIST_OPS=rust-resolver/crates/macdns-agent/src/blocklist_ops.rs
ENGINE=rust-resolver/crates/macdns-agent/src/engine.rs
CAPTIVE_ORCH=rust-resolver/crates/macdns-agent/src/captive_orch.rs
UPDATE_CHECKER=rust-resolver/crates/macdns-agent/src/update_checker.rs
AGENT_FFI=rust-resolver/crates/macdns-resolver/src/agent_ffi.rs

j18_write() {
    mkdir -p "$(dirname "$W/$1")"
    cat >"$W/$1"
}

j18_append() {
    cat >>"$W/$1"
}

j18_begin() {
    begin "$1"

    j18_write "$BLOCKLIST_OPS" <<'RUST'
impl BlocklistOrchestrator {
    async fn run_gated_force_update(&self, expected_session: u64) -> bool {
        let resolver = Arc::clone(&self.resolver);
        self.network_ready_gate
            .run(|| async move { resolver.force_blocklist_update(expected_session) })
            .await
    }
}
RUST

    j18_write "$ENGINE" <<'RUST'
impl AgentEngine {
    pub fn initialize_launch(&self) {
        if self.config.arm_network_ready_timeout_fallback {
            let gate = self.network_ready_gate.clone();
            gate.arm_timeout_fallback(Duration::from_secs(30));
        }
        if let Some(checker) = self.update_checker.clone() {
            let gate = self.network_ready_gate.clone();
            UpdateChecker::run_scheduled_checks(Duration::from_secs(7200), gate, None, move || {
                let _ = &checker;
                async {}
            });
        }
    }
}
RUST

    j18_write "$CAPTIVE_ORCH" <<'RUST'
impl AgentEngine {
    fn notify_healthy(&self) {
        self.network_ready_gate.mark_ready("direct-doh-healthy", None);
    }
}
RUST

    j18_write "$UPDATE_CHECKER" <<'RUST'
impl UpdateChecker {
    pub async fn run_scheduled_checks<F, Fut>(
        _interval: Duration,
        gate: NetworkReadyGate,
        _cancel: Option<CancelToken>,
        mut check: F,
    ) where
        F: FnMut() -> Fut,
        Fut: Future<Output = ()>,
    {
        gate.wait().await;
        check().await;
    }
}
RUST
}

# --- green -------------------------------------------------------------------

j18_begin "J18 is green on a compliant agent target"
expect J18 ok

j18_begin "J18 permits URLSession inside MacOSURLSessionTransport.swift"
j18_write Sources/MacDNSAgent/Services/MacOSURLSessionTransport.swift <<'SWIFT'
import Foundation

enum MacOSURLSessionTransport {
    static let session = URLSession(configuration: .ephemeral)
}
SWIFT
expect J18 ok

# --- the invariant text ------------------------------------------------------

j18_begin "J18 fails when the invariant leaves AGENTS.md"
drop AGENTS.md 'Agent-originated external network work'
expect J18 fail "no longer in AGENTS.md"

j18_begin "J18 fails when the invariant stops enumerating the gated work"
swap AGENTS.md 'Agent-originated external network work' \
    '- Agent-originated external network work is gated by NetworkReadyGate until first captive-portal .normal or the 30s fallback.'
expect J18 fail "no inventory to enforce"

# --- Rust gates & release paths ----------------------------------------------

j18_begin "J18 catches an ungated Rust start_blocklist_scheduler call in lifecycle.rs"
swap "$LIFECYCLE" 'self.schedule_gated_blocklist_scheduler(session_generation);' \
    '        let _ = self.resolver.start_blocklist_scheduler(session_generation);'
expect J18 fail "ungated call to start_blocklist_scheduler()"

j18_begin "J18 catches Rust start_blocklist_scheduler outside gate.run in another agent file"
put rust-resolver/crates/macdns-agent/src/stray_scheduler.rs \
    'fn stray(r: &Resolver) { let _ = r.start_blocklist_scheduler(1); }'
expect J18 fail "ungated call to start_blocklist_scheduler()"

j18_begin "J18 catches Rust start_blocklist_scheduler when gate.run wrapper is removed"
drop "$LIFECYCLE" 'gate.run(|| async move {'
drop "$LIFECYCLE" '            })'
drop "$LIFECYCLE" '            .await;'
expect J18 fail "ungated call to start_blocklist_scheduler()"

j18_begin "J18 catches an ungated Rust force_blocklist_update call in blocklist_ops.rs"
j18_append "$BLOCKLIST_OPS" <<'RUST'
fn stray_force(r: &Resolver) {
    let _ = r.force_blocklist_update(1);
}
RUST
expect J18 fail "ungated call to force_blocklist_update()"

j18_begin "J18 catches missing UpdateChecker::run_scheduled_checks in engine.rs"
drop "$ENGINE" 'UpdateChecker::run_scheduled_checks'
expect J18 fail "UpdateChecker::run_scheduled_checks() missing from engine.rs"

j18_begin "J18 catches missing arm_timeout_fallback in engine.rs"
drop "$ENGINE" 'arm_timeout_fallback'
expect J18 fail "arm_timeout_fallback() missing from engine.rs"

j18_begin "J18 catches missing gate.wait() in update_checker.rs"
drop "$UPDATE_CHECKER" 'gate.wait().await;'
expect J18 fail "gate.wait() missing from update_checker.rs"

j18_begin "J18 catches missing captive mark_ready in captive_orch.rs"
drop "$CAPTIVE_ORCH" 'mark_ready'
expect J18 fail "mark_ready() missing from captive_orch.rs"

# --- Swift boundary ----------------------------------------------------------

j18_begin "J18 catches direct URLSession use outside MacOSURLSessionTransport.swift"
j18_write Sources/MacDNSAgent/Services/RogueFetcher.swift <<'SWIFT'
import Foundation
enum RogueFetcher {
    static func fetch() { _ = URLSession.shared }
}
SWIFT
expect J18 fail "direct URLSession use in Swift agent outside MacOSURLSessionTransport.swift"

j18_begin "J18 catches engine_network_ready_mark fired outside !environment.isLive guard"
j18_append "$AGENT_MAIN" <<'SWIFT'

extension MacDNSAgent {
    func openRustGatePrematurely() {
        _ = AgentBindings.commandObject(
            handle: engineHandle,
            cmd: ["op": "engine_network_ready_mark", "reason": "early"]
        )
    }
}
SWIFT
expect J18 fail "ungated engine_network_ready_mark"

j18_begin "J18 catches MacDNSAgent.swift setting network_ready_initially_open to true"
swap "$AGENT_MAIN" '"network_ready_initially_open": false,' \
    '            "network_ready_initially_open": true,'
expect J18 fail "network_ready_initially_open must be literal false in Swift agent code"

j18_begin "J18 catches MacDNSAgent.swift setting network_ready_initially_open to a dynamic expression"
swap "$AGENT_MAIN" '"network_ready_initially_open": false,' \
    '            "network_ready_initially_open": environment.isLive,'
expect J18 fail "network_ready_initially_open must be literal false in Swift agent code"

j18_begin "J18 catches MacDNSAgent.swift setting network_ready_initially_open via multiline subscript assignment"
j18_append "$AGENT_MAIN" <<'SWIFT'

extension MacDNSAgent {
    func overrideEngineConfig(_ config: inout [String: Any]) {
        config["network_ready_initially_open"] = false
            || environment.maintenanceEnabled
    }
}
SWIFT
expect J18 fail "network_ready_initially_open must be literal false in Swift agent code"

# --- Rust FFI handle config & AgentEngine gate default -----------------------

j18_begin "J18 catches AgentHandleConfig defaulting network_ready_initially_open to true"
swap_after "$AGENT_FFI" 'state_file: String,' \
    '#[serde(default)]' \
    '    #[serde(default = "default_true")]'
expect J18 fail "AgentHandleConfig.network_ready_initially_open specifies a custom serde default"

j18_begin "J18 catches AgentEngine constructed with unconditional NetworkReadyGate::already_ready()"
drop "$AGENT_FFI" 'let gate = if config.network_ready_initially_open {'
drop "$AGENT_FFI" '} else {'
drop "$AGENT_FFI" 'NetworkReadyGate::new()'
swap_after "$AGENT_FFI" 'NetworkReadyGate::already_ready()' \
    '};' \
    ''
swap "$AGENT_FFI" 'NetworkReadyGate::already_ready()' \
    '        let gate = NetworkReadyGate::already_ready();'
expect J18 fail "AgentEngine gate creation no longer defaults to closed NetworkReadyGate::new()"

j18_begin "J18 catches AgentEngine gate inverting the network_ready_initially_open branch"
swap "$AGENT_FFI" 'let gate = if config.network_ready_initially_open {' \
    '        let gate = if !config.network_ready_initially_open {'
expect J18 fail "outside an explicit network_ready_initially_open opt-in"

# --- engine ------------------------------------------------------------------

j18_begin "J18 reports a crashed scanner as an error, never as a finding"
broken=$(clone_lint broken-awk-j18)
printf '\nfunction il_reserved(s, close) { return s }\n' >>"$broken/lib/awklib.awk"
expect_in "$broken" J18 error "scanner failed" "FAIL"
