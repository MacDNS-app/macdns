import Foundation

// The agent's blocklist edit. The configuration core writes the state file
// under the lock this thread holds, so the agent and the App fallback cannot
// interleave.
struct ConfigStore {
    func save(_ fragment: Data) throws {
        try ConfigBindings.withStateFileLock(stateFile: PathResolver.stateFile) {
            _ = StateFileStore.mutateBlocklist(stateFile: PathResolver.stateFile, fragment: fragment)
        }
    }
}
