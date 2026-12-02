# J19 — override / forward-zone policy replays state.json into the resolver on
# both paths that can make the resolver's copy stale: `start_services()` in
# `lifecycle.rs` and `save_full_config_prepared()` in `config_tx.rs`.

LIFECYCLE=rust-resolver/crates/macdns-agent/src/lifecycle.rs
CONFIG_TX=rust-resolver/crates/macdns-agent/src/config_tx.rs

begin "J19 is green on the compliant fixture"
expect J19 ok

begin "J19 fails when the invariant leaves AGENTS.md"
drop AGENTS.md 'replays it on every'
expect J19 fail "no longer in AGENTS.md"

begin "J19 catches publish_policy_snapshot stopping calling apply_policy_snapshot"
swap "$LIFECYCLE" 'self.resolver.apply_policy_snapshot(snapshot).is_ok()' \
    '        true'
expect J19 fail "publish_policy_snapshot no longer publishes a policy snapshot to the resolver"

begin "J19 catches apply_overrides_and_zones stopping calling publish_policy_snapshot"
swap "$LIFECYCLE" 'Ok(snapshot) => self.publish_policy_snapshot(&snapshot),' \
    '            Ok(_) => true,'
expect J19 fail "apply_overrides_and_zones no longer publishes a policy snapshot"

begin "J19 catches start_services stopping replaying overrides and zones"
swap "$LIFECYCLE" 'if !self.apply_overrides_and_zones(&startup_config) {' \
    '        if startup_config.is_empty() {'
expect J19 fail "start_services no longer replays state.json overrides and zones"

begin "J19 catches save_full_config_prepared dropping candidate_policy build"
swap "$CONFIG_TX" 'let candidate_policy = match self.build_runtime_policy_snapshot_with_host(&accepted_config) {' \
    '        let candidate_policy: Option<Vec<u8>> = match Err::<Vec<u8>, ()>(()) {'
expect J19 fail "save_full_config_prepared no longer builds candidate_policy via build_runtime_policy_snapshot"

begin "J19 catches save_full_config_prepared stopping publishing candidate_policy"
swap "$CONFIG_TX" '.is_some_and(|snapshot| self.publish_policy_snapshot(snapshot));' \
    '            .is_some();'
expect J19 fail "save_full_config_prepared no longer publishes the candidate policy snapshot"

begin "J19 catches save_full_config_prepared publishing previous_policy instead of candidate_policy"
swap "$CONFIG_TX" 'let applied_policy = candidate_policy' \
    '        let applied_policy = previous_policy'
expect J19 fail "save_full_config_prepared no longer publishes the candidate policy snapshot (candidate_policy)"

begin "J19 catches save_full_config_prepared substituting previous_policy via .and()"
swap "$CONFIG_TX" '.as_deref()' \
    '            .and(previous_policy.as_deref())'
expect J19 fail "save_full_config_prepared no longer publishes the candidate policy snapshot (candidate_policy)"

begin "J19 catches save_full_config_prepared falling back to previous_policy via .or()"
swap "$CONFIG_TX" '.as_deref()' \
    '            .or(previous_policy)\n            .as_deref()'
expect J19 fail "save_full_config_prepared no longer publishes the candidate policy snapshot (candidate_policy)"

begin "J19 catches save_full_config_prepared substituting snapshot via .map()"
swap "$CONFIG_TX" '.as_deref()' \
    '            .map(|_| previous_policy.as_deref().unwrap())'
expect J19 fail "save_full_config_prepared no longer publishes the candidate policy snapshot (candidate_policy)"

begin "J19 catches save_full_config_prepared shadowing candidate_policy before publication"
swap "$CONFIG_TX" 'let applied_policy = candidate_policy' \
    '        let candidate_policy = previous_policy;\n        let applied_policy = candidate_policy'
expect J19 fail "save_full_config_prepared no longer publishes the candidate policy snapshot (candidate_policy)"

begin "J19 catches save_full_config_prepared shadowing candidate_policy with let mut before publication"
swap "$CONFIG_TX" 'let applied_policy = candidate_policy' \
    '        let mut candidate_policy = previous_policy;\n        let applied_policy = candidate_policy'
expect J19 fail "save_full_config_prepared no longer publishes the candidate policy snapshot (candidate_policy)"

begin "J19 catches save_full_config_prepared reassigning candidate_policy before publication"
swap "$CONFIG_TX" 'let candidate_policy = match self.build_runtime_policy_snapshot_with_host(&accepted_config) {' \
    '        let mut candidate_policy = match self.build_runtime_policy_snapshot_with_host(&accepted_config) {'
swap "$CONFIG_TX" 'let applied_policy = candidate_policy' \
    '        candidate_policy = previous_policy;\n        let applied_policy = candidate_policy'
expect J19 fail "save_full_config_prepared no longer publishes the candidate policy snapshot (candidate_policy)"

begin "J19 catches save_full_config_prepared mutating candidate_policy via let mut and clone_from before publication"
swap "$CONFIG_TX" 'let candidate_policy = match self.build_runtime_policy_snapshot_with_host(&accepted_config) {' \
    '        let mut candidate_policy = match self.build_runtime_policy_snapshot_with_host(&accepted_config) {'
swap "$CONFIG_TX" 'let applied_policy = candidate_policy' \
    '        candidate_policy.clone_from(&previous_policy);\n        let applied_policy = candidate_policy'
expect J19 fail "save_full_config_prepared no longer publishes the candidate policy snapshot (candidate_policy) immutably"

begin "J19 follows a renamed candidate policy variable without hardcoding its name"
swap "$CONFIG_TX" 'let candidate_policy = match self.build_runtime_policy_snapshot_with_host(&accepted_config) {' \
    '        let next_policy = match self.build_runtime_policy_snapshot_with_host(&accepted_config) {'
swap "$CONFIG_TX" 'let applied_policy = candidate_policy' \
    '        let applied_policy = next_policy'
expect J19 ok

begin "J19 fails when apply_overrides_and_zones is renamed out from under it"
swap "$LIFECYCLE" 'pub(crate) fn apply_overrides_and_zones(&self, config: &JsonObject) -> bool {' \
    '    pub(crate) fn replay_persisted_policy(&self, config: &JsonObject) -> bool {'
expect J19 fail "not found; the invariant's implementation moved"

begin "J19 fails when lifecycle.rs is missing"
unlink "$LIFECYCLE"
expect J19 fail "expected file is missing"

begin "J19 fails when config_tx.rs is missing"
unlink "$CONFIG_TX"
expect J19 fail "expected file is missing"

# Every J19 check is a positive requirement, so a crashed scanner would report
# each of them as missing. It has to be an internal error instead.
begin "J19 reports a crashed scanner as an error, never as a finding"
broken=$(clone_lint broken-awk-j19)
printf '\nfunction il_reserved(s, close) { return s }\n' >>"$broken/lib/awklib.awk"
expect_in "$broken" J19 error "scanner failed" "FAIL"
