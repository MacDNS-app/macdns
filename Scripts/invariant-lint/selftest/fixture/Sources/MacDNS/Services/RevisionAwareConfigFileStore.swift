import Foundation

// The App fallback's only writer of the state file. The configuration core
// writes it, under its own state.json.lock.
struct RevisionAwareConfigFileStore {
    func save(_ snapshot: Data, revision: Int64) -> Int64? {
        StateFileStore.casSaveAppFallback(stateFile: PathResolver.stateFile, expectedRevision: revision, snapshot: snapshot)
    }
}
