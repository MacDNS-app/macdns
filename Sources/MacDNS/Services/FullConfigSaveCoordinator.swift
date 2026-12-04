// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

/// Save results the UI must be able to report instead of failing silently.
enum FullConfigSaveOutcome: Equatable {
    /// The write is durably persisted.
    case committed
    /// The Agent never answered a write. The snapshot is retained and no new
    /// transaction starts until an authoritative reload accounts for it.
    case stalled
    /// The Agent refused the write permanently.
    case rejected(reason: FullConfigSaveResponse.RejectionReason?)
    /// An authoritative reload accounted for a previously stalled write.
    case recovered
    /// The configuration changed after the App last loaded it. The write was
    /// dropped and the authoritative configuration replaced the edit.
    case conflict

    /// Persistent message for the App, or `nil` when nothing is wrong.
    var failureMessage: String? {
        switch self {
        case .committed, .recovered:
            return nil
        case .stalled:
            return
                "Configuration not confirmed: the Agent has not answered the last save. Retrying."
        case .rejected(let reason):
            return
                "Configuration not saved: \(Self.description(of: reason)). The last change was reverted."
        case .conflict:
            return
                "The configuration changed elsewhere, so the last change was not saved."
        }
    }

    private static func description(
        of reason: FullConfigSaveResponse.RejectionReason?
    ) -> String {
        switch reason {
        case .invalidConfiguration:
            return "the Agent rejected it as invalid"
        case .persistenceFailure:
            return "the Agent could not write the configuration file"
        case .runtimeApplyFailure:
            return "the Agent could not apply it to the resolver"
        case .revisionExhausted:
            return "the configuration revision limit was reached"
        case nil:
            return "the Agent refused it"
        }
    }
}

/// A configuration the App loaded as authoritative, and what it can be
/// compared by.
struct AuthoritativeConfig {
    enum Provenance: Equatable {
        /// Read by the configuration core, from the Agent or from `state.json`:
        /// `canonicalDocument` holds every value exactly as the file does.
        case rustExact(canonicalDocument: Data)
        /// Served by an Agent built before the core read `state.json`. Its
        /// numbers went through Foundation, so no comparison can prove that an
        /// edit still applies or that an unanswered write landed.
        case legacyAgentWithoutExactMetadata
        /// A dictionary the caller holds, compared as Foundation encodes it.
        case inMemoryDictionary
    }

    let displayConfig: [String: Any]
    let provenance: Provenance
}

extension AuthoritativeConfig.Provenance {
    /// The provenance as the save decision ops take it.
    var wire: String {
        switch self {
        case .rustExact: return "rust_exact"
        case .legacyAgentWithoutExactMetadata: return "legacy_agent"
        case .inMemoryDictionary: return "in_memory"
        }
    }
}

@MainActor
final class FullConfigSaveCoordinator {
    typealias SaveToAgent =
        ([String: Any]) async -> Result<FullConfigSaveResponse, XPCError>
    typealias LoadAuthoritativeConfig = () async -> AuthoritativeConfig?
    typealias ShouldUseFallback = () -> Bool
    typealias SaveFallback = ([String: Any], ConfigRevision) -> ConfigRevision?
    /// Shows a configuration in the App. Returns false when the App could not
    /// show it, so the coordinator keeps the revision and edit base it held.
    typealias ApplyAuthoritative = ([String: Any]) -> Bool
    typealias RetryDelay = (UInt64) async -> Void
    typealias PublishOutcome = (FullConfigSaveOutcome) -> Void
    typealias ReadRevision = ([String: Any]) -> ConfigRevision

    private enum SaveDisposition {
        case completed
        case retryLater(PendingSave)
        /// The write is unaccounted for: keep the snapshot, start nothing new.
        case stalled(PendingSave, expectedRevision: ConfigRevision)
    }

    private struct PendingSave {
        let snapshot: [String: Any]
        var agentAttempted: Bool
        /// The edit was already sent again on a newer revision. It holds
        /// through retries and stalled-write recovery, so an edit is resent
        /// at most once.
        var rebased = false
        let sequence: UInt64
    }

    /// A write the Agent never answered, kept until a reload accounts for it.
    private struct StalledWrite {
        let snapshot: [String: Any]
        let expectedRevision: ConfigRevision
    }

    private let saveToAgent: SaveToAgent
    private let loadAuthoritative: LoadAuthoritativeConfig
    private let shouldUseFallback: ShouldUseFallback
    private let saveFallback: SaveFallback
    private let applyAuthoritative: ApplyAuthoritative
    private let retryDelay: RetryDelay
    private let publishOutcome: PublishOutcome
    private let readRevision: ReadRevision

    /// The newest revision a read or an answer verified. It never goes back.
    private var verifiedRevision: ConfigRevision
    /// The last revision read had no answer from the configuration core.
    /// Nothing is written until a verified revision replaces it.
    private var revisionUnknown: Bool
    /// The revision the next write is sent on, `.max` while it is unknown.
    var revision: ConfigRevision {
        revisionUnknown ? .max : verifiedRevision
    }
    private var pendingSave: PendingSave?
    private var worker: Task<Void, Never>?
    private var enqueueSequence: UInt64 = 0
    private var settledSequence: UInt64 = 0
    private var isSleepingForRetry = false
    private var saveAttemptWaiters: [(target: UInt64, continuation: CheckedContinuation<Void, Never>)] = []
    private var stalledWrite: StalledWrite?
    /// A write the Agent refused that the App may still show, because no
    /// authoritative configuration has replaced it since. The next edit is a
    /// full snapshot that still carries its refused values, so it is rebuilt
    /// on a fresh reload before anything is sent (`reconcile`).
    private var refusedSnapshot: [String: Any]?
    /// The configuration the App's edits start from: the last one it loaded,
    /// applied or committed.
    private(set) var editBase: [String: Any]?
    /// Where `editBase` came from. A snapshot the App built is
    /// `.inMemoryDictionary`, because its Foundation encoding is exact.
    private var editBaseProvenance: AuthoritativeConfig.Provenance = .inMemoryDictionary

    var isIdle: Bool {
        worker == nil && pendingSave == nil
    }

    init(
        revision: ConfigRevision,
        saveToAgent: @escaping SaveToAgent,
        loadAuthoritativeConfig: @escaping LoadAuthoritativeConfig,
        shouldUseFallback: @escaping ShouldUseFallback = { false },
        saveFallback: @escaping SaveFallback,
        applyAuthoritative: @escaping ApplyAuthoritative,
        retryDelay: @escaping RetryDelay = { nanoseconds in
            try? await Task.sleep(nanoseconds: nanoseconds)
        },
        publishOutcome: @escaping PublishOutcome = { _ in },
        readRevision: @escaping ReadRevision = { ConfigRevisionPolicy.revision(from: $0) }
    ) {
        self.verifiedRevision = revision == .max ? 0 : max(0, revision)
        self.revisionUnknown = revision == .max
        self.saveToAgent = saveToAgent
        self.loadAuthoritative = loadAuthoritativeConfig
        self.shouldUseFallback = shouldUseFallback
        self.saveFallback = saveFallback
        self.applyAuthoritative = applyAuthoritative
        self.retryDelay = retryDelay
        self.publishOutcome = publishOutcome
        self.readRevision = readRevision
    }

    func adoptRevision(from config: [String: Any]) {
        adoptRevision(readRevision(config))
    }

    /// Adopts a configuration the App loaded and now shows.
    func adopt(
        loaded config: [String: Any],
        provenance: AuthoritativeConfig.Provenance = .inMemoryDictionary
    ) {
        setEditBase(AuthoritativeConfig(displayConfig: config, provenance: provenance))
        adoptRevision(from: config)
        refusedSnapshot = nil
    }

    private func setEditBase(_ config: AuthoritativeConfig) {
        editBase = config.displayConfig
        editBaseProvenance = config.provenance
    }

    private func setEditBase(snapshot: [String: Any]) {
        editBase = snapshot
        editBaseProvenance = .inMemoryDictionary
    }

    func enqueue(_ snapshot: [String: Any]) {
        enqueueSequence &+= 1
        pendingSave = PendingSave(
            snapshot: snapshot,
            agentAttempted: false,
            sequence: enqueueSequence
        )
        guard worker == nil else { return }
        worker = Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.worker = nil }
            await self.runLoop()
        }
    }

    /// Waits for every save already queued to finish its current attempt
    /// (including a conflict rebase), returning immediately once idle or
    /// before any retry backoff sleep so teardown cannot stall behind an
    /// unreachable or transitioning Agent.
    func waitForCurrentSaveAttempt() async {
        guard !isIdle, !isSleepingForRetry else { return }
        let target = enqueueSequence
        guard settledSequence < target else { return }
        await withCheckedContinuation { continuation in
            saveAttemptWaiters.append((target: target, continuation: continuation))
        }
    }

    private func wakeSaveAttemptWaiters(all: Bool = false) {
        guard !saveAttemptWaiters.isEmpty else { return }
        if all {
            let waiters = saveAttemptWaiters
            saveAttemptWaiters.removeAll()
            waiters.forEach { $0.continuation.resume() }
            return
        }
        var remaining: [(target: UInt64, continuation: CheckedContinuation<Void, Never>)] = []
        for waiter in saveAttemptWaiters {
            if waiter.target <= settledSequence {
                waiter.continuation.resume()
            } else {
                remaining.append(waiter)
            }
        }
        saveAttemptWaiters = remaining
    }

    private func runLoop() async {
        defer {
            isSleepingForRetry = false
            wakeSaveAttemptWaiters(all: true)
        }
        var deferredRetryCount = 0
        while let currentSave = pendingSave {
            pendingSave = nil
            switch await save(currentSave) {
            case .completed:
                deferredRetryCount = 0
                settledSequence = max(settledSequence, currentSave.sequence)
                wakeSaveAttemptWaiters()
            case .retryLater(let retry):
                if pendingSave != nil {
                    deferredRetryCount = 0
                    continue
                }
                pendingSave = retry
                wakeSaveAttemptWaiters(all: true)
                let delay = retryDelayNanoseconds(
                    deferredRetryCount: deferredRetryCount
                )
                deferredRetryCount += 1
                isSleepingForRetry = true
                await retryDelay(delay)
                isSleepingForRetry = false
            case .stalled(let retry, let expectedRevision):
                stalledWrite = StalledWrite(
                    snapshot: retry.snapshot,
                    expectedRevision: expectedRevision
                )
                publishOutcome(.stalled)
                if pendingSave == nil {
                    pendingSave = retry
                }
                wakeSaveAttemptWaiters(all: true)
                let delay = retryDelayNanoseconds(
                    deferredRetryCount: deferredRetryCount
                )
                deferredRetryCount += 1
                isSleepingForRetry = true
                await retryDelay(delay)
                isSleepingForRetry = false
            }
        }
    }

    private func save(_ initialSave: PendingSave) async -> SaveDisposition {
        var pending = initialSave

        if let stalledWrite {
            switch await confirmStalledWrite(stalledWrite, pending: &pending) {
            case .accountedFor, .dropped:
                return .completed
            case .unaccountable:
                return .retryLater(pending)
            case .supersedable:
                break
            }
        }

        if refusedSnapshot != nil {
            guard let authoritative = await loadAuthoritative() else {
                return .retryLater(pending)
            }
            guard pendingSave == nil else {
                return .completed
            }
            guard reconcile(&pending, with: authoritative) else {
                return .completed
            }
        }

        while revision < .max {
            let snapshot = pending.snapshot
            let expectedRevision = revision

            if !pending.agentAttempted && shouldUseFallback() {
                if let persistedRevision = saveFallback(
                    snapshot,
                    expectedRevision
                ), persistedRevision == expectedRevision + 1 {
                    adoptRevision(persistedRevision)
                    setEditBase(snapshot: snapshot)
                    publishOutcome(.committed)
                    return .completed
                }

                guard let authoritative = await loadAuthoritative() else {
                    return .retryLater(pending)
                }
                guard pendingSave == nil else {
                    return .completed
                }
                guard
                    rebase(
                        &pending, onto: authoritative,
                        exhausted: .rejected(reason: .persistenceFailure))
                else {
                    return .completed
                }
                continue
            }

            pending.agentAttempted = true
            let request = request(
                snapshot: snapshot,
                expectedRevision: expectedRevision
            )
            let result = await saveToAgent(request)

            switch result {
            case .success(let response):
                // A conflict keeps the stale revision until the authoritative
                // configuration replaces the edit, so no retry can win on it.
                if response.status != .conflict,
                    let authoritativeRevision = response.authoritativeRevision
                {
                    adoptRevision(authoritativeRevision)
                }

                switch response.status {
                case .committed, .alreadyCommitted:
                    if response.authoritativeRevision == nil {
                        adoptRevision(expectedRevision + 1)
                    }
                    setEditBase(snapshot: snapshot)
                    publishOutcome(.committed)
                    return .completed

                case .lifecycleBusy:
                    return .retryLater(pending)

                case .conflict:
                    guard let authoritative = await loadAuthoritative() else {
                        return .retryLater(pending)
                    }
                    // A newer snapshot was edited on the same stale
                    // configuration and conflicts in turn.
                    guard pendingSave == nil else {
                        return .completed
                    }
                    guard
                        rebase(&pending, onto: authoritative, exhausted: .conflict)
                    else {
                        return .completed
                    }

                case .rejected:
                    await settleRefusedWrite(
                        snapshot,
                        outcome: .rejected(reason: response.rejectionReason)
                    )
                    return .completed
                }

            case .failure(let error):
                if case .timeout = error {
                    return .stalled(
                        pending,
                        expectedRevision: expectedRevision
                    )
                }

                guard isAmbiguousWriteResult(error) else {
                    await settleRefusedWrite(snapshot, outcome: .rejected(reason: nil))
                    return .completed
                }

                guard let authoritative = await loadAuthoritative() else {
                    return .retryLater(pending)
                }

                if landing(snapshot, on: expectedRevision, in: authoritative) == .landed {
                    adoptRevision(readRevision(authoritative.displayConfig))
                    setEditBase(snapshot: snapshot)
                    applyIfCurrent(authoritative)
                    return .completed
                }
                guard pendingSave == nil else {
                    return .completed
                }
                guard
                    rebase(
                        &pending, onto: authoritative,
                        exhausted: .rejected(reason: nil))
                else {
                    return .completed
                }
            }
        }

        // The revision is unknown, so every edit, including one queued during
        // this reload, was made on a configuration that may predate it. The
        // recovered revision is adopted only together with showing its
        // document, and the queued edit is dropped instead of being sent on a
        // revision it never saw.
        guard let authoritative = await loadAuthoritative() else {
            return .retryLater(pending)
        }
        pendingSave = nil
        applyIfCurrent(authoritative)
        return .completed
    }

    private enum StalledWriteConfirmation {
        /// The stalled write landed. The pending snapshot needs nothing more.
        case accountedFor
        /// The Agent is still unreachable: confirm again, start no transaction.
        case unaccountable
        /// The pending snapshot may be written on the reloaded revision.
        case supersedable
        /// Another writer changed what the pending snapshot writes. The
        /// authoritative configuration replaced the edit.
        case dropped
    }

    /// A stalled write may still be running inside the Agent, so the only safe
    /// next step is an authoritative reload: it proves the connection recovered
    /// and reveals whether the write consumed the revision it was given. A
    /// revision consumed by anything else is handled like a conflict, and so
    /// is an old Agent's answer, which cannot prove the write did not land.
    ///
    /// The reloaded revision is adopted only together with what decides the
    /// next write: the landed write, or the rebase of `pending`. An edit made
    /// during the reload then goes out on the revision its base was read at
    /// and conflicts in turn, instead of overwriting a change it never saw.
    private func confirmStalledWrite(
        _ stalled: StalledWrite,
        pending: inout PendingSave
    ) async -> StalledWriteConfirmation {
        guard let authoritative = await loadAuthoritative() else {
            return .unaccountable
        }
        stalledWrite = nil
        publishOutcome(.recovered)

        switch landing(stalled.snapshot, on: stalled.expectedRevision, in: authoritative) {
        case .landed:
            adoptRevision(readRevision(authoritative.displayConfig))
            setEditBase(snapshot: stalled.snapshot)
            guard holds(pending.snapshot, in: authoritative) else {
                return .supersedable
            }
            applyIfCurrent(authoritative)
            return .accountedFor
        case .notLanded:
            return .supersedable
        case .overtaken:
            return rebase(&pending, onto: authoritative, exhausted: .conflict)
                ? .supersedable : .dropped
        }
    }

    /// Reverts a write the Agent refused to the authoritative configuration.
    /// Until a reload replaces it, the App keeps showing `refused`, and an
    /// edit queued meanwhile or made later is reconciled before it is sent.
    private func settleRefusedWrite(
        _ refused: [String: Any],
        outcome: FullConfigSaveOutcome
    ) async {
        publishOutcome(outcome)
        refusedSnapshot = refused
        guard let authoritative = await loadAuthoritative() else { return }
        guard var queued = pendingSave else {
            applyIfCurrent(authoritative)
            return
        }
        pendingSave = nil
        if reconcile(&queued, with: authoritative) {
            pendingSave = queued
        }
    }

    /// Rebuilds an edit made while the App still showed a refused write. The
    /// snapshot is full, so the keys the user changed are those whose value
    /// differs from the refused snapshot. Only those keep the edit's value.
    /// Every other key takes the authoritative value, so no refused value is
    /// sent again.
    ///
    /// The edit was made on a configuration that never saw what moved the
    /// revision past the one already held, so that revision is adopted only
    /// through the rebase of the edit: it goes out only when every value it
    /// writes still holds its edit-base value. Otherwise, or when the core
    /// cannot tell which keys changed, the authoritative configuration
    /// replaces the edit. Returns true when `pending` is to be sent.
    private func reconcile(
        _ pending: inout PendingSave,
        with authoritative: AuthoritativeConfig
    ) -> Bool {
        guard let refused = refusedSnapshot else { return true }
        guard let edited = Self.changedKeys(of: pending.snapshot, since: refused) else {
            applyIfCurrent(authoritative)
            publishOutcome(.conflict)
            return false
        }

        var shown = authoritative.displayConfig
        for key in edited {
            shown[key] = pending.snapshot[key]
        }
        let kept = pending.snapshot.keys.filter { !edited.contains($0) }
        let showsAuthoritativeValues = Self.sameValues(
            of: kept,
            Self.document(pending.snapshot),
            Self.document(authoritative)
        )
        // The rebuilt edit goes out only once the App shows it, so it is
        // shown before the rebase below can adopt the new revision.
        if !kept.isEmpty, !showsAuthoritativeValues, !applyAuthoritative(shown) {
            publishOutcome(.conflict)
            return false
        }
        if readRevision(authoritative.displayConfig) > verifiedRevision {
            guard rebase(&pending, onto: authoritative, exhausted: .conflict) else {
                return false
            }
        }
        pending = PendingSave(
            snapshot: pending.snapshot.keys.reduce(into: [:]) { $0[$1] = shown[$1] },
            agentAttempted: pending.agentAttempted,
            rebased: pending.rebased,
            sequence: pending.sequence
        )
        adoptRevision(readRevision(authoritative.displayConfig))
        setEditBase(authoritative)
        refusedSnapshot = nil
        return true
    }

    /// The keys of `snapshot` whose value differs from `previous`
    /// (`full_config_changed_keys`), or `nil` when the core cannot tell.
    private static func changedKeys(
        of snapshot: [String: Any],
        since previous: [String: Any]
    ) -> Set<String>? {
        let op = "full_config_changed_keys"
        guard let current = document(snapshot), let earlier = document(previous) else { return nil }
        return try? ConfigOp.store(["op": op], doc1: current, doc2: earlier)
            .flatMap { ConfigOp.strings($0, "keys", op: op) }
            .map(Set.init)
            .get()
    }

    /// `.max` is what `ConfigRevisionPolicy` answers when the core cannot
    /// read a revision. It blocks writes only until the next verified one.
    private func adoptRevision(_ authoritativeRevision: ConfigRevision) {
        guard authoritativeRevision != .max else {
            revisionUnknown = true
            return
        }
        verifiedRevision = max(verifiedRevision, authoritativeRevision)
        revisionUnknown = false
    }

    /// The revision and edit base follow only a document the App shows. When
    /// the App cannot show it, the next edit goes out on the revision it was
    /// made on and conflicts, or is held while that revision is unknown.
    private func applyIfCurrent(_ authoritative: AuthoritativeConfig) {
        guard pendingSave == nil else { return }
        let authoritativeRevision = readRevision(authoritative.displayConfig)
        guard authoritativeRevision >= verifiedRevision,
            applyAuthoritative(authoritative.displayConfig)
        else { return }
        adoptRevision(authoritativeRevision)
        setEditBase(authoritative)
        refusedSnapshot = nil
    }

    private func isAmbiguousWriteResult(_ error: XPCError) -> Bool {
        switch error {
        case .agentNotResponding, .connectionInterrupted, .decodingFailed:
            return true
        default:
            return false
        }
    }

    private func request(
        snapshot: [String: Any],
        expectedRevision: ConfigRevision
    ) -> [String: Any] {
        var request = snapshot
        request["configRevision"] = expectedRevision
        return request
    }

    private enum Landing: String {
        /// The write is in the authoritative configuration. The Agent may
        /// have consumed more revisions for state of its own.
        case landed
        /// Nothing consumed the revision the write was sent on.
        case notLanded = "not_landed"
        /// Handled like a conflict.
        case overtaken
    }

    /// Whether a write sent on `expectedRevision` is in `authoritative`
    /// (`full_config_write_landing`). When the core cannot answer, nothing is
    /// taken as landed.
    private func landing(
        _ snapshot: [String: Any],
        on expectedRevision: ConfigRevision,
        in authoritative: AuthoritativeConfig
    ) -> Landing {
        let op = "full_config_write_landing"
        let meta: [String: Any] = [
            "op": op,
            "expected_revision": expectedRevision,
            "authoritative_provenance": authoritative.provenance.wire,
        ]
        let answer = ConfigOp.store(meta, doc1: Self.document(snapshot), doc2: Self.document(authoritative))
            .flatMap { ConfigOp.choice($0, "verdict", op: op) as Result<Landing, ConfigOpError> }
        return (try? answer.get()) ?? .overtaken
    }

    /// Whether `authoritative` holds every value `snapshot` writes.
    private func holds(
        _ snapshot: [String: Any],
        in authoritative: AuthoritativeConfig
    ) -> Bool {
        Self.sameValues(
            of: Array(snapshot.keys),
            Self.document(snapshot),
            Self.document(authoritative)
        )
    }

    /// Decides what happens to a snapshot that could not be written on the
    /// revision the App held. Returns true when it is to be sent again: the
    /// Agent consumes revisions for state of its own, such as a blocklist
    /// refresh, and the edit still applies then. Otherwise the authoritative
    /// configuration replaces the edit and the App says why: a conflict, or
    /// `exhausted` when the second attempt failed as well.
    private func rebase(
        _ pending: inout PendingSave,
        onto authoritative: AuthoritativeConfig,
        exhausted: FullConfigSaveOutcome
    ) -> Bool {
        switch rebaseDecision(pending, onto: authoritative) {
        case .resend:
            adoptRevision(readRevision(authoritative.displayConfig))
            pending.rebased = true
            return true
        case .dropExhausted:
            applyIfCurrent(authoritative)
            publishOutcome(exhausted)
            return false
        case .dropConflict:
            applyIfCurrent(authoritative)
            publishOutcome(.conflict)
            return false
        }
    }

    private enum RebaseDecision: String {
        case resend
        case dropConflict = "drop_conflict"
        case dropExhausted = "drop_exhausted"
    }

    /// `full_config_rebase`: the edit is resent at most once, and only when
    /// every value it writes still holds, in `authoritative`, the value the
    /// edit started from. When the core cannot answer, the edit is dropped as
    /// a conflict, so nothing is resent on a guess.
    private func rebaseDecision(
        _ pending: PendingSave,
        onto authoritative: AuthoritativeConfig
    ) -> RebaseDecision {
        let op = "full_config_rebase"
        let meta: [String: Any] = [
            "op": op,
            "keys": Array(pending.snapshot.keys),
            "already_rebased": pending.rebased,
            "edit_base_provenance": editBaseProvenance.wire,
            "authoritative_provenance": authoritative.provenance.wire,
        ]
        let editBaseDocument = editBase.flatMap {
            Self.document(AuthoritativeConfig(displayConfig: $0, provenance: editBaseProvenance))
        }
        let answer = ConfigOp.store(meta, doc1: editBaseDocument, doc2: Self.document(authoritative))
            .flatMap { ConfigOp.choice($0, "decision", op: op) as Result<RebaseDecision, ConfigOpError> }
        return (try? answer.get()) ?? .dropConflict
    }

    /// The bytes `compare_key_subset` reads for `config`: the core's exact
    /// document when it read one, else the Foundation encoding.
    private static func document(_ config: AuthoritativeConfig) -> Data? {
        if case .rustExact(let canonical) = config.provenance {
            return canonical
        }
        return document(config.displayConfig)
    }

    private static func document(_ config: [String: Any]) -> Data? {
        ConfigOp.storeDocument(config)
    }

    /// Whether `first` and `second` hold the same value, or both none, under
    /// every key of `keys` except `configRevision` and `timestamp`, compared
    /// by the core's `compare_key_subset`. False when a document is missing or
    /// the core cannot answer, so no write is taken as landed and no edit is
    /// resent on a guess.
    private static func sameValues(
        of keys: [String],
        _ first: Data?,
        _ second: Data?
    ) -> Bool {
        compare(keys, first, second) ?? false
    }

    /// `compare_key_subset`, or `nil` when a document is missing or the core
    /// cannot answer.
    private static func compare(
        _ keys: [String],
        _ first: Data?,
        _ second: Data?
    ) -> Bool? {
        let op = "compare_key_subset"
        guard let firstData = first, let secondData = second else {
            return nil
        }
        let result = ConfigOp.store(["op": op, "keys": keys], doc1: firstData, doc2: secondData)
            .flatMap { ConfigOp.boolean($0, "equal", op: op) }
        return try? result.get()
    }

    private func retryDelayNanoseconds(
        deferredRetryCount: Int
    ) -> UInt64 {
        let cappedRetryCount = min(deferredRetryCount, 4)
        return 100_000_000 << UInt64(cappedRetryCount)
    }
}

@MainActor
enum FullConfigSnapshotBuilder {
    static func build(
        isEnabled: Bool,
        dnssecEnabled: Bool,
        logQueriesEnabled: Bool,
        logRepliesEnabled: Bool,
        prefetchEnabled: Bool,
        serveExpiredEnabled: Bool,
        dohProviders: Set<DoHProviderID>,
        dohDispatchMode: DoHDispatchMode,
        dnsAnswerRefinementEnabled: Bool,
        blockDohDotEnabled: Bool,
        rebindingProtectionEnabled: Bool = PolicyMetadata.current.rebindingDefaultEnabled,
        rebindingBlockedRanges: Set<RebindingRangeID> = Set(RebindingRangeID.defaultBlockedRanges),
        rebindingAllowedDomains: [AllowedDomain] = [],
        queryHistory: QueryHistorySettings,
        customZones: [ForwardZone],
        dnsOverrides: [DNSOverride],
        allowedDomains: [AllowedDomain]
    ) -> [String: Any] {
        var snapshot: [String: Any] = [
            "isEnabled": isEnabled,
            "dnssecEnabled": dnssecEnabled,
            "logQueriesEnabled": logQueriesEnabled,
            "logRepliesEnabled": logRepliesEnabled,
            "prefetchEnabled": prefetchEnabled,
            "serveExpiredEnabled": serveExpiredEnabled,
            "dohProviders": DoHProviderID.allCases
                .filter { dohProviders.contains($0) }
                .map(\.rawValue),
            "dohDispatchMode": dohDispatchMode.rawValue,
            "dnsAnswerRefinementEnabled": dnsAnswerRefinementEnabled,
            "blockDohDotEnabled": blockDohDotEnabled,
            "rebindingProtectionEnabled": rebindingProtectionEnabled,
            "rebindingBlockedRanges": RebindingRangeID.canonicalOrder
                .filter { rebindingBlockedRanges.contains($0) }
                .map(\.rawValue),
            "rebindingAllowedDomains": rebindingAllowedDomains.map { $0.toDictionary() },
            "customZones": customZones.map { $0.toDictionary() },
            "dnsOverrides": dnsOverrides.map { $0.toDictionary() },
            "allowlist": allowedDomains.map { $0.toDictionary() },
        ]
        snapshot.merge(queryHistory.stateDictionary) { _, history in history }
        return snapshot
    }
}
