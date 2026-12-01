# J07 — state.json is the single source of truth for user config.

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

begin "J07 fails when the Agent's save leaves the core's lock"
drop Sources/MacDNSAgent/MacDNSAgent.swift 'ConfigBindings.withStateFileLock(stateFile: stateFile)'
expect J07 fail "no longer holds the core's state.json.lock"

# The allowlist sync takes the same lock with the same arguments, so a match
# anywhere in the file would keep passing on an unlocked save.
begin "J07 fails when only the save transaction leaves the core's lock"
swap Sources/MacDNSAgent/MacDNSAgent.swift \
    'return try ConfigBindings.withStateFileLock(stateFile: stateFile) {' \
    '            return try ({'
expect J07 fail "no longer holds the core's state.json.lock"

begin "J07 fails when the save transaction runs after its lock closes"
swap Sources/MacDNSAgent/MacDNSAgent.swift \
    'return try ConfigBindings.withStateFileLock(stateFile: stateFile) {' \
    '            try ConfigBindings.withStateFileLock(stateFile: stateFile) {}; return ({'
expect J07 fail "no longer holds the core's state.json.lock"

begin "J07 catches a second caller of the locked save outside the lock"
add Sources/MacDNSAgent/MacDNSAgent.swift \
    'extension MacDNSAgent { func saveUnlocked() { _ = saveFullConfigTransactionLocked(config: [:]) } }'
expect J07 fail "no longer holds the core's state.json.lock"

begin "J07 catches a save prepared outside the locked transaction"
add Sources/MacDNSAgent/Services/ConfigStore.swift \
    'func prepareEarly(_ p: Data) { _ = StateFileStore.prepareFullConfigSave(stateFile: PathResolver.stateFile, payload: p) }'
expect J07 fail "prepared outside the Agent's locked save transaction"

begin "J07 fails when the save transaction outlives its lock"
drop Sources/MacDNSAgent/MacDNSAgent.swift 'defer { StateFileStore.discardTransaction(transactionID) }'
expect J07 fail "the Agent's locked save transaction no longer ends its core transaction"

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
