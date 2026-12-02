# J07 — state.json is the single source of truth for user config.

CONFIG_TX=rust-resolver/crates/macdns-agent/src/config_tx.rs

begin "J07 fails when the invariant leaves AGENTS.md"
drop AGENTS.md 'single source of truth for user config'
expect J07 fail "no longer in AGENTS.md"

begin "J07 catches a second config location"
put Sources/MacDNSAgent/Services/LegacyStore.swift \
    'let legacy = base.appendingPathComponent("state.json")'
expect J07 fail "config path built outside PathResolver"

begin "J07 catches a Swift write of the state file"
add Sources/MacDNSAgent/Services/ConfigStore.swift \
    'func saveUnlocked(_ d: Data) throws { try d.write(to: PathResolver.stateFile) }'
expect J07 fail "Swift write of the state file"

# Holding a lock never made a Swift write lossless or size-checked.
begin "J07 catches a Swift write of the state file even inside the core's lock"
add Sources/MacDNSAgent/Services/ConfigStore.swift \
    'func saveLocked(_ d: Data) throws { try ConfigBindings.withStateFileLock(stateFile: PathResolver.stateFile) { try d.write(to: PathResolver.stateFile) } }'
expect J07 fail "Swift write of the state file"

begin "J07 catches StateFileLock taken on the state file"
add Sources/MacDNSAgent/Services/ConfigStore.swift \
    'func read() -> StateFileLoadResult { StateFileLock.load(stateFile: PathResolver.stateFile) }'
expect J07 fail "StateFileLock on the state file"

begin "J07 catches StateFileLock locking the state file of a store"
add Sources/MacDNSAgent/Services/ConfigStore.swift \
    'func locked() throws { try StateFileLock.withExclusiveLock(stateFile: self.stateFile) {} }'
expect J07 fail "StateFileLock on the state file"

begin "J07 permits StateFileLock on license.json"
add Sources/MacDNSAgent/Services/ConfigStore.swift \
    'func license() throws { try StateFileLock.withExclusiveLock(stateFile: path) {} }'
expect J07 ok

begin "J07 catches direct Swift flock() calls in production sources"
add Sources/MacDNSAgent/Services/ConfigStore.swift \
    'func lockRaw(_ fd: Int32) { _ = flock(fd, LOCK_EX) }'
expect J07 fail "direct Swift flock() call"

begin "J07 catches a second App-side writer"
put Sources/MacDNS/Services/DirectConfigWriter.swift \
    'let written = StateFileStore.casSaveAppFallback(stateFile: PathResolver.stateFile, expectedRevision: 1, snapshot: data)'
expect J07 fail "App-side state-file write outside RevisionAwareConfigFileStore"

# The blocklist ops write the state file too. Only the Agent calls them.
begin "J07 catches an App-side blocklist edit"
put Sources/MacDNS/Services/BlocklistEditor.swift \
    'let edited = StateFileStore.mutateBlocklist(stateFile: PathResolver.stateFile, fragment: data)'
expect J07 fail "App-side state-file write outside RevisionAwareConfigFileStore"

begin "J07 catches an App-side blocklist bootstrap"
put Sources/MacDNS/Services/BlocklistEditor.swift \
    'let settled = StateFileStore.bootstrapBlocklist(stateFile: PathResolver.stateFile, legacyFile: PathResolver.blocklistSettingsFile)'
expect J07 fail "App-side state-file write outside RevisionAwareConfigFileStore"

# Reading the fragment writes nothing.
begin "J07 permits an App-side blocklist read"
put Sources/MacDNS/Services/BlocklistReader.swift \
    'let read = StateFileStore.readBlocklist(stateFile: PathResolver.stateFile)'
expect J07 ok

begin "J07 catches a parallel persistence store"
add Sources/MacDNS/ViewModels/AppViewModel.swift \
    'func cacheServers(_ s: [String]) { UserDefaults.standard.set(s, forKey: "dnsServers") }'
expect J07 fail "parallel persistence store outside the allowlist"

# The allowlist is keyed on the enclosing function, so it exempts one call site
# rather than the API. The baseline proves the exemption works; this proves it is
# not a blanket pass for UserDefaults.
begin "J07 allowlist does not extend to a second function in the same file"
add Sources/MacDNS/ViewModels/AppViewModel.swift \
    'func rememberLastTab(_ t: Int) { UserDefaults.standard.set(t, forKey: "tab") }'
expect J07 fail "in rememberLastTab"

begin "J07 fails when PathResolver stops defining state.json"
drop Sources/Shared/PathResolver.swift 'appendingPathComponent("state.json")'
expect J07 fail "PathResolver no longer defines state.json"

begin "J07 fails when the App store stops writing through the core"
drop Sources/MacDNS/Services/RevisionAwareConfigFileStore.swift 'StateFileStore.casSaveAppFallback('
expect J07 fail "no longer writes through cas_save_app_fallback"

# --- check 6: Rust save transaction lock, prepare confinement, and Drop guard -

begin "J07 fails when the Rust save transaction drops file_lock::acquire"
drop "$CONFIG_TX" 'file_lock::acquire(&self.config.state_file)'
expect J07 fail "no longer holds the core's state.json.lock"

# The allowlist sync takes the same lock in the same file, so a match anywhere
# in config_tx.rs would keep passing when only save_full_config drops its lock.
begin "J07 fails when only save_full_config drops file_lock::acquire"
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    'let _state_lock = match file_lock::acquire(&self.config.state_file) {' \
    '        let _state_lock = match Ok::<(), ()>(()) {'
expect J07 fail "no longer holds the core's state.json.lock"

begin "J07 fails when save_full_config_locked runs before file_lock::acquire"
swap "$CONFIG_TX" 'pub fn save_full_config(&self, payload_bytes: &[u8]) -> FullConfigSaveResponse {' \
    '    pub fn save_full_config(&self, payload_bytes: &[u8]) -> FullConfigSaveResponse { let _ = self.save_full_config_locked(payload_bytes);'
expect J07 fail "no longer holds the core's state.json.lock"

begin "J07 fails when the lock guard closes before save_full_config_locked"
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    'let _state_lock = match file_lock::acquire(&self.config.state_file) {' \
    '        let _state_lock = { let _g = match file_lock::acquire(&self.config.state_file) {'
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    '        };' \
    '        }; };'
expect J07 fail "no longer holds the core's state.json.lock"

begin "J07 fails when file_lock::acquire is dropped immediately via wildcard"
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    'let _state_lock = match file_lock::acquire(&self.config.state_file) {' \
    '        let _ = match file_lock::acquire(&self.config.state_file) {'
expect J07 fail "no longer holds the core's state.json.lock"

begin "J07 fails when the lock guard is explicitly dropped before save_full_config_locked"
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    'self.save_full_config_locked(payload_bytes)' \
    '        drop(_state_lock); self.save_full_config_locked(payload_bytes)'
expect J07 fail "no longer holds the core's state.json.lock"

begin "J07 fails when the lock guard is dropped across multiple lines before save_full_config_locked"
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    'self.save_full_config_locked(payload_bytes)' \
    '        drop(\n            _state_lock\n        );\n        self.save_full_config_locked(payload_bytes)'
expect J07 fail "no longer holds the core's state.json.lock"

begin "J07 fails when the lock guard is moved into an alias and dropped before save_full_config_locked"
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    'self.save_full_config_locked(payload_bytes)' \
    '        let finished = _state_lock; drop(finished);\n        self.save_full_config_locked(payload_bytes)'
expect J07 fail "no longer holds the core's state.json.lock"

begin "J07 fails when match Ok arm discards the lock guard as unit"
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    'Ok(guard) => guard,' \
    '            Ok(_guard) => (),'
expect J07 fail "no longer holds the core's state.json.lock"

begin "J07 fails when match Ok arm discards the lock guard in a block"
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    'Ok(guard) => guard,' \
    '            Ok(guard) => { drop(guard); },'
expect J07 fail "no longer holds the core's state.json.lock"

begin "J07 fails when match Err arm does not exit before save_full_config_locked"
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    'Err(_) => return FullConfigSaveResponse::rejected(),' \
    '            Err(_) => { log::error!("lock failed"); },'
expect J07 fail "no longer holds the core's state.json.lock"

begin "J07 fails when match Err arm only returns conditionally and acquires another lock"
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    'Err(_) => return FullConfigSaveResponse::rejected(),' \
    '            Err(_) => { if false { return FullConfigSaveResponse::rejected(); } file_lock::acquire(&self.config.projection_file).unwrap() },'
expect J07 fail "no longer holds the core's state.json.lock"

begin "J07 permits let-else guard binding whose else block unconditionally diverges"
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    'let _state_lock = match file_lock::acquire(&self.config.state_file) {' \
    '        let Ok(_state_lock) = file_lock::acquire(&self.config.state_file) else {'
drop "$CONFIG_TX" 'Ok(guard) => guard,'
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    'Err(_) => return FullConfigSaveResponse::rejected(),' \
    '            return FullConfigSaveResponse::rejected();'
expect J07 ok

begin "J07 fails when let-else guard binding only returns conditionally in its else block"
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    'let _state_lock = match file_lock::acquire(&self.config.state_file) {' \
    '        let Ok(_state_lock) = file_lock::acquire(&self.config.state_file) else {'
drop "$CONFIG_TX" 'Ok(guard) => guard,'
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    'Err(_) => return FullConfigSaveResponse::rejected(),' \
    '            if false { return FullConfigSaveResponse::rejected(); } break;'
expect J07 fail "no longer holds the core's state.json.lock"

begin "J07 fails when direct file_lock::acquire binding uses .ok()"
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    'let _state_lock = match file_lock::acquire(&self.config.state_file) {' \
    '        let _state_lock = file_lock::acquire(&self.config.state_file).ok();'
drop "$CONFIG_TX" 'Ok(guard) => guard,'
drop "$CONFIG_TX" 'Err(_) => return FullConfigSaveResponse::rejected(),'
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    '        };' \
    ''
expect J07 fail "no longer holds the core's state.json.lock"

begin "J07 fails when direct file_lock::acquire binding uses .ok()?"
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    'let _state_lock = match file_lock::acquire(&self.config.state_file) {' \
    '        let _state_lock = file_lock::acquire(&self.config.state_file).ok()?;'
drop "$CONFIG_TX" 'Ok(guard) => guard,'
drop "$CONFIG_TX" 'Err(_) => return FullConfigSaveResponse::rejected(),'
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    '        };' \
    ''
expect J07 fail "no longer holds the core's state.json.lock"

begin "J07 fails when direct file_lock::acquire binding discards the guard via is_ok()"
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    'let _state_lock = match file_lock::acquire(&self.config.state_file) {' \
    '        let _state_lock = file_lock::acquire(&self.config.state_file).is_ok();'
drop "$CONFIG_TX" 'Ok(guard) => guard,'
drop "$CONFIG_TX" 'Err(_) => return FullConfigSaveResponse::rejected(),'
swap_after "$CONFIG_TX" 'pub fn save_full_config(' \
    '        };' \
    ''
expect J07 fail "no longer holds the core's state.json.lock"

begin "J07 catches a second caller of save_full_config_locked outside the lock in config_tx.rs"
add "$CONFIG_TX" 'impl AgentEngine { fn save_unlocked(&self, b: &[u8]) { let _ = self.save_full_config_locked(b); } }'
expect J07 fail "no longer holds the core's state.json.lock"

begin "J07 catches a second caller of save_full_config_locked in another Rust agent file"
put rust-resolver/crates/macdns-agent/src/stray_save.rs \
    'fn stray(e: &AgentEngine, b: &[u8]) { let _ = e.save_full_config_locked(b); }'
expect J07 fail "no longer holds the core's state.json.lock"

begin "J07 catches prepare_full_config_save outside save_full_config_locked in config_tx.rs"
add "$CONFIG_TX" 'fn stray_prepare() -> &'\''static str { "prepare_full_config_save" }'
expect J07 fail "prepared outside the Agent's locked save transaction"

begin "J07 catches prepare_full_config_save in another Rust agent file"
put rust-resolver/crates/macdns-agent/src/stray_prepare.rs \
    'const OP: &str = "prepare_full_config_save";'
expect J07 fail "prepared outside the Agent's locked save transaction"

begin "J07 catches a Swift Agent call to StateFileStore.prepareFullConfigSave"
add Sources/MacDNSAgent/Services/ConfigStore.swift \
    'func prepareEarly(_ p: Data) { _ = StateFileStore.prepareFullConfigSave(stateFile: PathResolver.stateFile, payload: p) }'
expect J07 fail "prepared outside the Agent's locked save transaction"

begin "J07 fails when save_full_config_locked stops preparing the save"
drop "$CONFIG_TX" '"prepare_full_config_save"'
expect J07 fail "save_full_config_locked no longer prepares the save"

begin "J07 fails when save_full_config_locked drops PreparedTxGuard"
swap "$CONFIG_TX" 'let _tx_guard = PreparedTxGuard {' \
    '            let _tx_id = {'
drop "$CONFIG_TX" 'tx_id: tx_id.to_owned(),'
expect J07 fail "no longer binds PreparedTxGuard"

begin "J07 fails when PreparedTxGuard is discarded via wildcard"
swap "$CONFIG_TX" 'let _tx_guard = PreparedTxGuard {' \
    '            let _ = PreparedTxGuard {'
expect J07 fail "no longer binds PreparedTxGuard"

begin "J07 fails when PreparedTxGuard Drop stops discarding the core transaction"
drop "$CONFIG_TX" '"discard_full_config_tx"'
expect J07 fail "no longer discards its core transaction via discard_full_config_tx"

begin "J07 fails when config_tx.rs is missing"
unlink "$CONFIG_TX"
expect J07 fail "expected file is missing"

begin "J07 permits the update prompt timestamp in its dedicated function"
put Sources/MacDNS/Services/UpdatePromptHistory.swift \
    'func persistedUpdatePromptHistory() { UserDefaults.standard.set(["2.0.0": Date()], forKey: "softwareUpdatePromptDates") }'
expect J07 ok

begin "J07 rejects a config store next to update prompt history"
put Sources/MacDNS/Services/UpdatePromptHistory.swift \
    'func cacheServers() { UserDefaults.standard.set(["1.1.1.1"], forKey: "dnsServers") }'
expect J07 fail "in cacheServers"

begin "J07 update prompt exception does not extend to other files"
put Sources/MacDNS/Services/OtherStore.swift \
    'func persistedUpdatePromptHistory() { UserDefaults.standard.set(true, forKey: "isEnabled") }'
expect J07 fail "in persistedUpdatePromptHistory"
