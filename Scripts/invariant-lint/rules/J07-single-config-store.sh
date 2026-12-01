#!/bin/sh
# J7: `state.json` is the single source of truth for user config.
#
# Enforced mechanically as six properties:
#   1. PathResolver is the only place that names a config file or the support dir
#   2. no Swift code writes the state file: the configuration core does
#      (StateFileStore over `dns_config_store_json`), under its state.json.lock
#   3. the Swift StateFileLock never takes the state file: it is a second flock
#      on the same lock file, so one thread holding both waits forever
#   4. inside the App target, only the revision-aware store asks the core to
#      write the state file
#   5. no parallel persistence store (UserDefaults & friends) holds config
#   6. the Agent's save transaction prepares, commits and rolls back inside the
#      core's lock: its locked body runs only inside the closure that
#      `saveFullConfigTransaction` hands to ConfigBindings.withStateFileLock,
#      it is the only place that prepares a save, and it ends the core
#      transaction before returning. A lock anywhere else in the file (the
#      allowlist sync takes the same one) does not count.
#   7. positive anchors: PathResolver still owns state.json and the App store
#      still writes through cas_save_app_fallback
set -u

LINT_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$LINT_DIR/lib/common.sh"

rule_begin "J07 single config store" "single source of truth for user config"

PATH_RESOLVER="$REPO_ROOT/Sources/Shared/PathResolver.swift"
APP_STORE="$REPO_ROOT/Sources/MacDNS/Services/RevisionAwareConfigFileStore.swift"
AGENT="$REPO_ROOT/Sources/MacDNSAgent/MacDNSAgent.swift"

require_file "$PATH_RESOLVER" || rule_end
require_file "$APP_STORE" || rule_end
require_file "$AGENT" || rule_end

SWIFT=$(swift_files "$REPO_ROOT/Sources")
APP_SWIFT=$(swift_files "$REPO_ROOT/Sources/MacDNS")
AGENT_SWIFT=$(swift_files "$REPO_ROOT/Sources/MacDNSAgent")
assert_plain_paths "$SWIFT"

# The destination label, not the write call: `try data.write(` and
# `to: PathResolver.stateFile,` land on separate lines after formatting.
STATE_WRITE_RE='to:[ ]*[A-Za-z0-9_.]*stateFile'

# 1. Config file paths and the support directory are PathResolver's alone.
lint_awk -v re='appendingPathComponent[(]"[^"]*[.]json"|Application Support' \
    -v skip='/Sources/Shared/PathResolver[.]swift$' \
    -f "$AWKLIB" -f "$GREP_CODE_AWK" $SWIFT
report_stream "config path built outside PathResolver — a second config location splits state"

# 2. The core writes the state file. A Swift write drops values Foundation
#    cannot hold and skips the size limits checked before the rename.
lint_awk -v re="$STATE_WRITE_RE" \
    -f "$AWKLIB" -f "$GREP_CODE_AWK" $SWIFT
report_stream "Swift write of the state file — only the configuration core writes it (StateFileStore)"

# 3. StateFileLock never takes the state file, and production Swift code never
#    calls flock(2) directly — both state.json and license.json locks live in
#    Rust (ConfigBindings.withStateFileLock and macdns-license).
lint_awk -v re='StateFileLock[.][A-Za-z]+[(]stateFile:[ ]*[A-Za-z0-9_.]*stateFile' \
    -f "$AWKLIB" -f "$GREP_CODE_AWK" $SWIFT
report_stream "StateFileLock on the state file — take state.json.lock through ConfigBindings.withStateFileLock"
lint_awk -v re='(^|[^A-Za-z0-9_])flock[(]' \
    -f "$AWKLIB" -f "$GREP_CODE_AWK" $SWIFT
report_stream "direct Swift flock() call — file locking belongs in the Rust core"

# 4. The App target's file fallback asks the core to write from one place only.
lint_awk -v re='StateFileStore[.](casSaveAppFallback|prepareFullConfigSave|write|mutateBlocklist|bootstrapBlocklist)[(]' \
    -v skip='/RevisionAwareConfigFileStore[.]swift$' \
    -f "$AWKLIB" -f "$GREP_CODE_AWK" $APP_SWIFT
report_stream "App-side state-file write outside RevisionAwareConfigFileStore"

# 5. No parallel persistence store for configuration.
#
# Allowlist, presentation timestamps only:
#   sendNotificationOnce  AppViewModel's 24h notification cooldown timestamp.
#                         A presentation timestamp, never read back as config.
#   persistedUpdatePromptHistory  UpdatePromptHistory's version + prompt date.
#                                 Scoped to its file, never read back as config.
lint_awk -v store_re='UserDefaults|NSUbiquitousKeyValueStore|AppStorage|CFPreferences[A-Za-z]*[(]|SecItemAdd|NSKeyedArchiver' \
    -v allowed='sendNotificationOnce' \
    -v scoped_file='/Sources/MacDNS/Services/UpdatePromptHistory[.]swift$' \
    -v scoped_function='persistedUpdatePromptHistory' \
    -f "$AWKLIB" -f "$LINT_DIR/lib/J07-parallel-store.awk" $SWIFT
report_stream "parallel persistence store outside the allowlist"

# 6. The save transaction holds the core's lock from prepare to rollback. The
#    core transaction exists only between prepare and discard, so commit and
#    rollback cannot run outside the lock while both stay in the locked body.
SAVE_LOCKED='saveFullConfigTransactionLocked'
lint_awk -v fn_re='func[ ]+saveFullConfigTransaction[(]' \
    -v lock_re='ConfigBindings[.]withStateFileLock[(]stateFile: stateFile[)]' \
    -v call_re="${SAVE_LOCKED}[(]" \
    -v subject="$AGENT" -v missing="no $SAVE_LOCKED call inside the closure saveFullConfigTransaction passes to the lock" \
    -f "$AWKLIB" -f "$LINT_DIR/lib/J07-scoped-call.awk" $AGENT_SWIFT
report_stream "the Agent's save transaction no longer holds the core's state.json.lock"
lint_awk -v fn_re="func[ ]+${SAVE_LOCKED}[(]" \
    -v call_re='StateFileStore[.]prepareFullConfigSave[(]' \
    -v subject="$AGENT" -v missing="$SAVE_LOCKED no longer prepares the save" \
    -f "$AWKLIB" -f "$LINT_DIR/lib/J07-scoped-call.awk" $AGENT_SWIFT
report_stream "save prepared outside the Agent's locked save transaction"
require_region_present "$AGENT" "func[ ]+${SAVE_LOCKED}[(]" 'StateFileStore[.]discardTransaction[(]' \
    "the Agent's locked save transaction no longer ends its core transaction, so a commit or rollback could run after the lock is released"

# 7. Positive anchors, so the rule cannot pass because the code vanished.
require_present "$PATH_RESOLVER" 'appendingPathComponent[(]"state[.]json"[)]' \
    "PathResolver no longer defines state.json; checks 1-4 have lost their subject"
require_present "$APP_STORE" 'StateFileStore[.]casSaveAppFallback[(]' \
    "the App-side config store no longer writes through cas_save_app_fallback"

rule_end
