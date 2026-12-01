// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// Gate 2A characterization of the Wave 2 captive-portal ABI fixtures.
///
/// Each JSON file under `Tests/Fixtures/captive-abi/` pins the `meta` inputs
/// and `baseline` outputs produced by today's Swift implementation. The Rust
/// port runs the exact same fixture files in `cargo test`.
final class CaptiveABICharacterizationTests: XCTestCase {
    private static func fixtureURL(_ filename: String, file: StaticString = #filePath) -> URL {
        URL(fileURLWithPath: "\(file)")
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Fixtures/captive-abi")
            .appendingPathComponent(filename)
    }

    private static func loadFixture<T: Decodable>(_ filename: String, as type: T.Type) throws -> T {
        let url = fixtureURL(filename)
        let data = try Data(contentsOf: url)
        return try JSONDecoder().decode(T.self, from: data)
    }

    // MARK: - captive-connectivity-decide.json

    func testCaptiveConnectivityDecideFixture() throws {
        let fixture = try Self.loadFixture(
            "captive-connectivity-decide.json",
            as: ConnectivityFixtureFile.self
        )
        XCTAssertEqual(fixture.baselineSource, "swift")
        XCTAssertFalse(fixture.vectors.isEmpty)

        for vector in fixture.vectors {
            switch vector.meta.op {
            case "connectivity_decide":
                let http = try parseHTTP(XCTUnwrap(vector.meta.http, vector.name))
                let directDoH = try parseDirectDoH(XCTUnwrap(vector.meta.directDoh, vector.name))
                let networkDNS = try parseNetworkDNS(XCTUnwrap(vector.meta.networkDns, vector.name))
                let resolver = try parseResolver(XCTUnwrap(vector.meta.resolver, vector.name))
                let actual = CaptiveConnectivityPolicy.decide(
                    http: http,
                    directDoH: directDoH,
                    networkDNS: networkDNS,
                    resolver: resolver
                )
                let expected = try XCTUnwrap(vector.baseline, vector.name)
                XCTAssertEqual(encodeDecision(actual), expected, vector.name)

            case "connectivity_needs_network_dns_probe":
                let http = try parseHTTP(XCTUnwrap(vector.meta.http, vector.name))
                let directDoH = try parseDirectDoH(XCTUnwrap(vector.meta.directDoh, vector.name))
                let resolver = try parseResolver(XCTUnwrap(vector.meta.resolver, vector.name))
                let actual = CaptiveConnectivityPolicy.needsNetworkDNSProbe(
                    http: http,
                    directDoH: directDoH,
                    resolver: resolver
                )
                let expected = try XCTUnwrap(vector.baseline?.needsProbe, vector.name)
                XCTAssertEqual(actual, expected, vector.name)

            case "connectivity_tracker_sequence":
                let required = try XCTUnwrap(vector.meta.confirmationsRequired, vector.name)
                let steps = try XCTUnwrap(vector.steps, vector.name)
                XCTAssertFalse(steps.isEmpty, vector.name)
                var tracker = CaptiveConnectivityConfirmationTracker(confirmationsRequired: required)

                for (index, step) in steps.enumerated() {
                    let label = "\(vector.name) step[\(index)]"
                    switch step.meta.op {
                    case "connectivity_tracker_consume":
                        let decision = try parseDecision(
                            decision: XCTUnwrap(step.meta.decision, label),
                            outcome: step.meta.outcome,
                            portalCleared: step.meta.portalCleared
                        )
                        let update = tracker.consume(decision)
                        XCTAssertEqual(
                            encodeTrackerStep(update: update, confirmed: tracker.confirmedOutcome),
                            step.baseline,
                            label
                        )

                    case "connectivity_tracker_reset_candidate":
                        tracker.resetCandidate()
                        XCTAssertEqual(
                            encodeTrackerConfirmedOnly(tracker.confirmedOutcome),
                            step.baseline,
                            label
                        )

                    case "connectivity_tracker_invalidate_network":
                        tracker.invalidateNetwork()
                        XCTAssertEqual(
                            encodeTrackerConfirmedOnly(tracker.confirmedOutcome),
                            step.baseline,
                            label
                        )

                    default:
                        XCTFail("Unknown tracker step op \(step.meta.op) in \(label)")
                    }
                }

            default:
                XCTFail("Unknown connectivity op \(vector.meta.op) in \(vector.name)")
            }
        }
    }

    // MARK: - captive-polling-phase.json

    func testCaptivePollingPhaseFixture() throws {
        let fixture = try Self.loadFixture(
            "captive-polling-phase.json",
            as: PollingFixtureFile.self
        )
        XCTAssertEqual(fixture.baselineSource, "swift")
        XCTAssertFalse(fixture.vectors.isEmpty)

        for vector in fixture.vectors {
            XCTAssertEqual(vector.meta.op, "polling_phase_sequence", vector.name)
            var polling = CaptivePollingPhase(maxAttempts: vector.meta.maxAttempts)
            XCTAssertFalse(vector.steps.isEmpty, vector.name)

            for (index, step) in vector.steps.enumerated() {
                let label = "\(vector.name) step[\(index)]"
                switch step.meta.op {
                case "polling_confirm_captive":
                    let statusChanged = try XCTUnwrap(step.meta.statusChanged, label)
                    let isPolling = try XCTUnwrap(step.meta.isPolling, label)
                    let decision = polling.confirmCaptive(
                        statusChanged: statusChanged,
                        isPolling: isPolling
                    )
                    let actual = PollingStepBaseline(
                        decision: encodePollingDecision(decision),
                        allowed: nil,
                        attempts: polling.attempts,
                        isExhausted: polling.isExhausted
                    )
                    XCTAssertEqual(actual, step.baseline, label)

                case "polling_record_attempt":
                    let allowed = polling.recordAttempt()
                    let actual = PollingStepBaseline(
                        decision: nil,
                        allowed: allowed,
                        attempts: polling.attempts,
                        isExhausted: polling.isExhausted
                    )
                    XCTAssertEqual(actual, step.baseline, label)

                case "polling_reset":
                    polling.reset()
                    let actual = PollingStepBaseline(
                        decision: nil,
                        allowed: nil,
                        attempts: polling.attempts,
                        isExhausted: polling.isExhausted
                    )
                    XCTAssertEqual(actual, step.baseline, label)

                default:
                    XCTFail("Unknown polling step op \(step.meta.op) in \(label)")
                }
            }
        }
    }

    // MARK: - captive-decision-policy.json

    func testCaptiveDecisionPolicyFixture() throws {
        let fixture = try Self.loadFixture(
            "captive-decision-policy.json",
            as: DecisionPolicyFixtureFile.self
        )
        XCTAssertEqual(fixture.baselineSource, "swift")
        XCTAssertFalse(fixture.vectors.isEmpty)

        for vector in fixture.vectors {
            switch vector.meta.op {
            case "compatibility_mode_from_flags":
                let fullBypass = try XCTUnwrap(vector.meta.fullBypassActive, vector.name)
                let forwarding = try XCTUnwrap(vector.meta.forwarding, vector.name)
                let actual = CaptivePortalCompatibilityMode.from(
                    fullBypassActive: fullBypass,
                    forwarding: forwarding
                )
                XCTAssertEqual(encodeCompatibilityMode(actual), vector.baseline.mode, vector.name)

            case "approval_grant":
                let network = try XCTUnwrap(vector.meta.networkIdentity, vector.name)
                let now = Date(timeIntervalSince1970: try XCTUnwrap(vector.meta.nowEpochSecs, vector.name))
                let grant = CaptivePortalFullBypassApproval.grant(networkIdentity: network, at: now)
                XCTAssertEqual(grant.networkIdentity, vector.baseline.networkIdentity, vector.name)
                XCTAssertEqual(
                    grant.expiresAt.timeIntervalSince1970,
                    vector.baseline.expiresAtEpochSecs,
                    vector.name
                )
                XCTAssertEqual(
                    CaptivePortalFullBypassApproval.window,
                    vector.baseline.windowSecs,
                    vector.name
                )

            case "approval_authorizes":
                let appNet = try XCTUnwrap(vector.meta.approvalNetworkIdentity, vector.name)
                let appExp = try XCTUnwrap(vector.meta.approvalExpiresAtEpochSecs, vector.name)
                let now = Date(timeIntervalSince1970: try XCTUnwrap(vector.meta.nowEpochSecs, vector.name))
                let approval = CaptivePortalFullBypassApproval(
                    networkIdentity: appNet,
                    expiresAt: Date(timeIntervalSince1970: appExp)
                )
                let authorized = approval.authorizes(
                    networkIdentity: vector.meta.networkIdentity,
                    at: now
                )
                XCTAssertEqual(authorized, vector.baseline.authorized, vector.name)

            case "decision_policy_mode":
                let suspected = try XCTUnwrap(vector.meta.portalSuspected, vector.name)
                let now = Date(timeIntervalSince1970: try XCTUnwrap(vector.meta.nowEpochSecs, vector.name))
                let approval = makeApproval(
                    networkIdentity: vector.meta.approvalNetworkIdentity,
                    expiresAtEpochSecs: vector.meta.approvalExpiresAtEpochSecs
                )
                let policy = CaptivePortalDecisionPolicy(
                    portalSuspected: suspected,
                    networkIdentity: vector.meta.networkIdentity,
                    approval: approval,
                    now: now
                )
                XCTAssertEqual(encodeCompatibilityMode(policy.mode), vector.baseline.mode, vector.name)

            case "decision_policy_continuation":
                let fullBypass = try XCTUnwrap(vector.meta.fullBypassActive, vector.name)
                let now = Date(timeIntervalSince1970: try XCTUnwrap(vector.meta.nowEpochSecs, vector.name))
                let approval = makeApproval(
                    networkIdentity: vector.meta.approvalNetworkIdentity,
                    expiresAtEpochSecs: vector.meta.approvalExpiresAtEpochSecs
                )
                let actual = CaptivePortalDecisionPolicy.continuation(
                    fullBypassActive: fullBypass,
                    networkIdentity: vector.meta.networkIdentity,
                    approval: approval,
                    now: now
                )
                XCTAssertEqual(
                    encodeContinuation(actual),
                    vector.baseline.continuation,
                    vector.name
                )

            case "approval_activation_applies_immediately":
                let status = try parsePortalStatus(XCTUnwrap(vector.meta.detectorStatus, vector.name))
                let fullBypass = try XCTUnwrap(vector.meta.fullBypassActive, vector.name)
                let actual = CaptiveApprovalActivationPolicy.appliesImmediately(
                    detectorStatus: status,
                    fullBypassActive: fullBypass
                )
                XCTAssertEqual(actual, vector.baseline.appliesImmediately, vector.name)

            case "approval_activation_needs_constrained_forwarding":
                let status = try parsePortalStatus(XCTUnwrap(vector.meta.detectorStatus, vector.name))
                let actual = CaptiveApprovalActivationPolicy.needsConstrainedForwarding(status)
                XCTAssertEqual(actual, vector.baseline.needsConstrainedForwarding, vector.name)

            default:
                XCTFail("Unknown decision policy op \(vector.meta.op) in \(vector.name)")
            }
        }
    }

    // MARK: - captive-forwarding-transition.json

    func testCaptiveForwardingTransitionFixture() throws {
        let fixture = try Self.loadFixture(
            "captive-forwarding-transition.json",
            as: ForwardingTransitionFixtureFile.self
        )
        XCTAssertEqual(fixture.baselineSource, "swift")
        XCTAssertFalse(fixture.vectors.isEmpty)

        for vector in fixture.vectors {
            switch vector.meta.op {
            case "compatibility_transition_action":
                let action = CompatibilityTransitionPolicy.action(
                    forwardingEnabled: try XCTUnwrap(vector.meta.forwardingEnabled, vector.name),
                    fullBypassActive: try XCTUnwrap(vector.meta.fullBypassActive, vector.name),
                    portalCleared: try XCTUnwrap(vector.meta.portalCleared, vector.name)
                )
                XCTAssertEqual(
                    encodeCompatibilityTransitionAction(action),
                    vector.baseline.action,
                    vector.name
                )

            case "forwarding_next_intent":
                let intent = ForwardingTransitionPolicy.nextIntent(
                    currentStopGeneration: try XCTUnwrap(vector.meta.currentStopGeneration, vector.name),
                    currentTransitionGeneration: try XCTUnwrap(vector.meta.currentTransitionGeneration, vector.name),
                    currentLifecycleGeneration: try XCTUnwrap(vector.meta.currentLifecycleGeneration, vector.name),
                    callbackLifecycleGeneration: try XCTUnwrap(vector.meta.callbackLifecycleGeneration, vector.name),
                    acceptingCallbacks: try XCTUnwrap(vector.meta.acceptingCallbacks, vector.name),
                    isStopping: try XCTUnwrap(vector.meta.isStopping, vector.name),
                    resolverRunning: try XCTUnwrap(vector.meta.resolverRunning, vector.name),
                    captiveBypassEnabled: try XCTUnwrap(vector.meta.captiveBypassEnabled, vector.name)
                )
                XCTAssertEqual(intent != nil, vector.baseline.accepted, vector.name)
                XCTAssertEqual(intent?.stopGeneration, vector.baseline.stopGeneration, vector.name)
                XCTAssertEqual(intent?.transitionGeneration, vector.baseline.transitionGeneration, vector.name)

            case "forwarding_is_current_intent":
                let intent = ForwardingTransitionIntent(
                    stopGeneration: try XCTUnwrap(vector.meta.intentStopGeneration, vector.name),
                    transitionGeneration: try XCTUnwrap(vector.meta.intentTransitionGeneration, vector.name)
                )
                let actual = ForwardingTransitionPolicy.isCurrentIntent(
                    intent,
                    currentStopGeneration: try XCTUnwrap(vector.meta.currentStopGeneration, vector.name),
                    currentTransitionGeneration: try XCTUnwrap(vector.meta.currentTransitionGeneration, vector.name),
                    isStopping: try XCTUnwrap(vector.meta.isStopping, vector.name),
                    resolverRunning: try XCTUnwrap(vector.meta.resolverRunning, vector.name),
                    captiveBypassEnabled: try XCTUnwrap(vector.meta.captiveBypassEnabled, vector.name)
                )
                XCTAssertEqual(actual, vector.baseline.isCurrent, vector.name)

            case "forwarding_may_publish":
                let captured = ForwardingTransitionSnapshot(
                    stopGeneration: try XCTUnwrap(vector.meta.capturedStopGeneration, vector.name),
                    transitionGeneration: try XCTUnwrap(vector.meta.capturedTransitionGeneration, vector.name),
                    resolverRunning: try XCTUnwrap(vector.meta.capturedResolverRunning, vector.name),
                    forwardingEnabled: try XCTUnwrap(vector.meta.capturedForwardingEnabled, vector.name)
                )
                let current = ForwardingTransitionSnapshot(
                    stopGeneration: try XCTUnwrap(vector.meta.currentStopGeneration, vector.name),
                    transitionGeneration: try XCTUnwrap(vector.meta.currentTransitionGeneration, vector.name),
                    resolverRunning: try XCTUnwrap(vector.meta.currentResolverRunning, vector.name),
                    forwardingEnabled: try XCTUnwrap(vector.meta.currentForwardingEnabled, vector.name)
                )
                let actual = ForwardingTransitionPolicy.mayPublish(
                    captured: captured,
                    current: current
                )
                XCTAssertEqual(actual, vector.baseline.mayPublish, vector.name)

            case "forwarding_generation_after_fail_safe":
                let actual = ForwardingTransitionPolicy.generationAfterFailSafeStateChange(
                    expectedGeneration: try XCTUnwrap(vector.meta.expectedGeneration, vector.name),
                    currentGeneration: try XCTUnwrap(vector.meta.currentGeneration, vector.name)
                )
                XCTAssertEqual(actual, vector.baseline.nextGeneration, vector.name)

            case "forwarding_fail_safe_authorization":
                let actual = ForwardingFailSafeAuthorizationPolicy.action(
                    isStopping: try XCTUnwrap(vector.meta.isStopping, vector.name),
                    stopGenerationMatches: try XCTUnwrap(vector.meta.stopGenerationMatches, vector.name),
                    transitionGenerationMatches: try XCTUnwrap(vector.meta.transitionGenerationMatches, vector.name),
                    bypassAlreadyActive: try XCTUnwrap(vector.meta.bypassAlreadyActive, vector.name),
                    fullBypassAuthorized: try XCTUnwrap(vector.meta.fullBypassAuthorized, vector.name)
                )
                XCTAssertEqual(
                    encodeFailSafeAuthAction(actual),
                    vector.baseline.action,
                    vector.name
                )

            default:
                XCTFail("Unknown forwarding transition op \(vector.meta.op) in \(vector.name)")
            }
        }
    }

    // MARK: - captive-http-probe-parse.json

    func testCaptiveHTTPProbeParseFixture() throws {
        let fixture = try Self.loadFixture(
            "captive-http-probe-parse.json",
            as: HTTPProbeParseFixtureFile.self
        )
        XCTAssertEqual(fixture.baselineSource, "swift")
        XCTAssertFalse(fixture.vectors.isEmpty)

        for vector in fixture.vectors {
            XCTAssertEqual(vector.meta.op, "http_probe_classify", vector.name)
            let data: Data?
            if let b64 = vector.meta.bodyB64 {
                data = try XCTUnwrap(Data(base64Encoded: b64), vector.name)
            } else {
                data = nil
            }

            let actual = CaptivePortalDetector.classifyHTTPProbe(
                transportErrorKind: vector.meta.transportErrorKind,
                statusCode: vector.meta.statusCode,
                body: data
            )
            XCTAssertEqual(actual.rawValue, vector.baseline.evidence, vector.name)
        }
    }

    // MARK: - Helpers

    private func parseHTTP(_ raw: String) throws -> CaptiveHTTPProbeEvidence {
        guard let value = CaptiveHTTPProbeEvidence(rawValue: raw) else {
            throw FixtureDecodeError("unknown http evidence: \(raw)")
        }
        return value
    }

    private func parseDirectDoH(_ raw: String) throws -> DirectDoHProbeEvidence {
        switch raw {
        case "not_run": return .notRun
        case "success": return .success
        case "failure": return .failure
        default: throw FixtureDecodeError("unknown direct_doh: \(raw)")
        }
    }

    private func parseNetworkDNS(_ raw: String) throws -> NetworkDNSProbeEvidence {
        switch raw {
        case "not_run": return .notRun
        case "answered": return .answered
        case "unanswered": return .unanswered
        default: throw FixtureDecodeError("unknown network_dns: \(raw)")
        }
    }

    private func parseResolver(_ raw: String) throws -> ResolverProbeAvailability {
        switch raw {
        case "unavailable": return .unavailable
        case "available_warming_up": return .available(warmingUp: true)
        case "available_ready": return .available(warmingUp: false)
        default: throw FixtureDecodeError("unknown resolver: \(raw)")
        }
    }

    private func parsePortalStatus(_ raw: String) throws -> CaptivePortalStatus {
        switch raw {
        case "unknown": return .unknown
        case "normal": return .normal
        case "captive": return .captive
        case "dns_intercepted": return .dnsIntercepted
        default: throw FixtureDecodeError("unknown detector_status: \(raw)")
        }
    }

    private func parseDecision(
        decision: String,
        outcome: String?,
        portalCleared: Bool?
    ) throws -> CaptiveConnectivityDecision {
        switch decision {
        case "retry":
            return .retry
        case "prepare_resolver":
            return .prepareResolver
        case "candidate":
            switch outcome {
            case "healthy":
                return .candidate(.healthy)
            case "captive":
                return .candidate(.captive)
            case "compatibility_required":
                return .candidate(
                    .compatibilityRequired(
                        portalCleared: try XCTUnwrap(portalCleared, "portal_cleared")
                    )
                )
            default:
                throw FixtureDecodeError("unknown outcome: \(String(describing: outcome))")
            }
        default:
            throw FixtureDecodeError("unknown decision: \(decision)")
        }
    }

    private func encodeOutcome(_ outcome: CaptiveConnectivityOutcome) -> (String, Bool?, String) {
        switch outcome {
        case .healthy:
            return ("healthy", nil, "normal")
        case .captive:
            return ("captive", nil, "captive")
        case .compatibilityRequired(let portalCleared):
            return ("compatibility_required", portalCleared, "dns_intercepted")
        }
    }

    private func encodeDecision(_ decision: CaptiveConnectivityDecision) -> ConnectivityBaseline {
        switch decision {
        case .retry:
            return ConnectivityBaseline(
                decision: "retry",
                outcome: nil,
                portalCleared: nil,
                status: nil,
                needsProbe: nil
            )
        case .prepareResolver:
            return ConnectivityBaseline(
                decision: "prepare_resolver",
                outcome: nil,
                portalCleared: nil,
                status: nil,
                needsProbe: nil
            )
        case .candidate(let outcome):
            let (name, cleared, status) = encodeOutcome(outcome)
            XCTAssertEqual(encodePortalStatus(outcome.status), status)
            return ConnectivityBaseline(
                decision: "candidate",
                outcome: name,
                portalCleared: cleared,
                status: status,
                needsProbe: nil
            )
        }
    }

    private func encodePortalStatus(_ status: CaptivePortalStatus) -> String {
        switch status {
        case .unknown: return "unknown"
        case .normal: return "normal"
        case .captive: return "captive"
        case .dnsIntercepted: return "dns_intercepted"
        }
    }

    private func encodeTrackerStep(
        update: CaptiveConnectivityConfirmationUpdate,
        confirmed: CaptiveConnectivityOutcome?
    ) -> TrackerStepBaseline {
        let confirmedEncoded = confirmed.map(encodeOutcome)
        switch update {
        case .pending:
            return TrackerStepBaseline(
                update: "pending",
                outcome: nil,
                portalCleared: nil,
                changed: nil,
                confirmedOutcome: confirmedEncoded?.0,
                confirmedPortalCleared: confirmedEncoded?.1
            )
        case .retry:
            return TrackerStepBaseline(
                update: "retry",
                outcome: nil,
                portalCleared: nil,
                changed: nil,
                confirmedOutcome: confirmedEncoded?.0,
                confirmedPortalCleared: confirmedEncoded?.1
            )
        case .prepareResolver:
            return TrackerStepBaseline(
                update: "prepare_resolver",
                outcome: nil,
                portalCleared: nil,
                changed: nil,
                confirmedOutcome: confirmedEncoded?.0,
                confirmedPortalCleared: confirmedEncoded?.1
            )
        case .confirmed(let outcome, let changed):
            let (name, cleared, _) = encodeOutcome(outcome)
            return TrackerStepBaseline(
                update: "confirmed",
                outcome: name,
                portalCleared: cleared,
                changed: changed,
                confirmedOutcome: confirmedEncoded?.0,
                confirmedPortalCleared: confirmedEncoded?.1
            )
        }
    }

    private func encodeTrackerConfirmedOnly(
        _ confirmed: CaptiveConnectivityOutcome?
    ) -> TrackerStepBaseline {
        let confirmedEncoded = confirmed.map(encodeOutcome)
        return TrackerStepBaseline(
            update: nil,
            outcome: nil,
            portalCleared: nil,
            changed: nil,
            confirmedOutcome: confirmedEncoded?.0,
            confirmedPortalCleared: confirmedEncoded?.1
        )
    }

    private func encodePollingDecision(_ decision: CaptivePollingPhase.Decision) -> String {
        switch decision {
        case .enterIntensivePolling: return "enter_intensive_polling"
        case .continueIntensivePolling: return "continue_intensive_polling"
        case .remainInHealthCheck: return "remain_in_health_check"
        }
    }

    private func encodeCompatibilityMode(_ mode: CaptivePortalCompatibilityMode) -> String {
        switch mode {
        case .none: return "none"
        case .scopedForwarding: return "scoped_forwarding"
        case .approvedFullBypass: return "approved_full_bypass"
        }
    }

    private func encodeContinuation(_ continuation: CaptiveFullBypassContinuation) -> String {
        switch continuation {
        case .none: return "none"
        case .keepBypass: return "keep_bypass"
        case .dropApproval: return "drop_approval"
        case .revokeBypass: return "revoke_bypass"
        }
    }

    private func encodeCompatibilityTransitionAction(_ action: CompatibilityTransitionAction) -> String {
        switch action {
        case .keepScopedForwarding: return "keep_scoped_forwarding"
        case .keepApprovedBypass: return "keep_approved_bypass"
        case .restoreScopedForwardingFromBypass: return "restore_scoped_forwarding_from_bypass"
        case .establishScopedForwarding: return "establish_scoped_forwarding"
        }
    }

    private func encodeFailSafeAuthAction(
        _ action: ForwardingFailSafeAuthorizationPolicy.Action
    ) -> String {
        switch action {
        case .discard: return "discard"
        case .claimFullBypass: return "claim_full_bypass"
        case .keepProtectionClosed: return "keep_protection_closed"
        }
    }

    private func makeApproval(
        networkIdentity: String?,
        expiresAtEpochSecs: Double?
    ) -> CaptivePortalFullBypassApproval? {
        guard let networkIdentity, let expiresAtEpochSecs else { return nil }
        return CaptivePortalFullBypassApproval(
            networkIdentity: networkIdentity,
            expiresAt: Date(timeIntervalSince1970: expiresAtEpochSecs)
        )
    }
}

// MARK: - Fixture Models

private struct FixtureDecodeError: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

private struct ConnectivityFixtureFile: Decodable {
    let baselineSource: String
    let vectors: [ConnectivityVector]

    enum CodingKeys: String, CodingKey {
        case baselineSource = "baseline_source"
        case vectors
    }
}

private struct ConnectivityVector: Decodable {
    let name: String
    let meta: ConnectivityMeta
    let baseline: ConnectivityBaseline?
    let steps: [TrackerStep]?
}

private struct ConnectivityMeta: Decodable {
    let op: String
    let http: String?
    let directDoh: String?
    let networkDns: String?
    let resolver: String?
    let confirmationsRequired: Int?

    enum CodingKeys: String, CodingKey {
        case op
        case http
        case directDoh = "direct_doh"
        case networkDns = "network_dns"
        case resolver
        case confirmationsRequired = "confirmations_required"
    }
}

private struct ConnectivityBaseline: Decodable, Equatable {
    let decision: String?
    let outcome: String?
    let portalCleared: Bool?
    let status: String?
    let needsProbe: Bool?

    enum CodingKeys: String, CodingKey {
        case decision
        case outcome
        case portalCleared = "portal_cleared"
        case status
        case needsProbe = "needs_probe"
    }
}

private struct TrackerStep: Decodable {
    let meta: TrackerStepMeta
    let baseline: TrackerStepBaseline
}

private struct TrackerStepMeta: Decodable {
    let op: String
    let decision: String?
    let outcome: String?
    let portalCleared: Bool?

    enum CodingKeys: String, CodingKey {
        case op
        case decision
        case outcome
        case portalCleared = "portal_cleared"
    }
}

private struct TrackerStepBaseline: Decodable, Equatable {
    let update: String?
    let outcome: String?
    let portalCleared: Bool?
    let changed: Bool?
    let confirmedOutcome: String?
    let confirmedPortalCleared: Bool?

    enum CodingKeys: String, CodingKey {
        case update
        case outcome
        case portalCleared = "portal_cleared"
        case changed
        case confirmedOutcome = "confirmed_outcome"
        case confirmedPortalCleared = "confirmed_portal_cleared"
    }
}

private struct PollingFixtureFile: Decodable {
    let baselineSource: String
    let vectors: [PollingVector]

    enum CodingKeys: String, CodingKey {
        case baselineSource = "baseline_source"
        case vectors
    }
}

private struct PollingVector: Decodable {
    let name: String
    let meta: PollingMeta
    let steps: [PollingStep]
}

private struct PollingMeta: Decodable {
    let op: String
    let maxAttempts: Int

    enum CodingKeys: String, CodingKey {
        case op
        case maxAttempts = "max_attempts"
    }
}

private struct PollingStep: Decodable {
    let meta: PollingStepMeta
    let baseline: PollingStepBaseline
}

private struct PollingStepMeta: Decodable {
    let op: String
    let statusChanged: Bool?
    let isPolling: Bool?

    enum CodingKeys: String, CodingKey {
        case op
        case statusChanged = "status_changed"
        case isPolling = "is_polling"
    }
}

private struct PollingStepBaseline: Decodable, Equatable {
    let decision: String?
    let allowed: Bool?
    let attempts: Int
    let isExhausted: Bool

    enum CodingKeys: String, CodingKey {
        case decision
        case allowed
        case attempts
        case isExhausted = "is_exhausted"
    }
}

private struct DecisionPolicyFixtureFile: Decodable {
    let baselineSource: String
    let vectors: [DecisionPolicyVector]

    enum CodingKeys: String, CodingKey {
        case baselineSource = "baseline_source"
        case vectors
    }
}

private struct DecisionPolicyVector: Decodable {
    let name: String
    let meta: DecisionPolicyMeta
    let baseline: DecisionPolicyBaseline
}

private struct DecisionPolicyMeta: Decodable {
    let op: String
    let fullBypassActive: Bool?
    let forwarding: Bool?
    let portalSuspected: Bool?
    let networkIdentity: String?
    let approvalNetworkIdentity: String?
    let approvalExpiresAtEpochSecs: Double?
    let nowEpochSecs: Double?
    let detectorStatus: String?

    enum CodingKeys: String, CodingKey {
        case op
        case fullBypassActive = "full_bypass_active"
        case forwarding
        case portalSuspected = "portal_suspected"
        case networkIdentity = "network_identity"
        case approvalNetworkIdentity = "approval_network_identity"
        case approvalExpiresAtEpochSecs = "approval_expires_at_epoch_secs"
        case nowEpochSecs = "now_epoch_secs"
        case detectorStatus = "detector_status"
    }
}

private struct DecisionPolicyBaseline: Decodable, Equatable {
    let mode: String?
    let networkIdentity: String?
    let expiresAtEpochSecs: Double?
    let windowSecs: Double?
    let authorized: Bool?
    let continuation: String?
    let appliesImmediately: Bool?
    let needsConstrainedForwarding: Bool?

    enum CodingKeys: String, CodingKey {
        case mode
        case networkIdentity = "network_identity"
        case expiresAtEpochSecs = "expires_at_epoch_secs"
        case windowSecs = "window_secs"
        case authorized
        case continuation
        case appliesImmediately = "applies_immediately"
        case needsConstrainedForwarding = "needs_constrained_forwarding"
    }
}

private struct ForwardingTransitionFixtureFile: Decodable {
    let baselineSource: String
    let vectors: [ForwardingTransitionVector]

    enum CodingKeys: String, CodingKey {
        case baselineSource = "baseline_source"
        case vectors
    }
}

private struct ForwardingTransitionVector: Decodable {
    let name: String
    let meta: ForwardingTransitionMeta
    let baseline: ForwardingTransitionBaseline
}

private struct ForwardingTransitionMeta: Decodable {
    let op: String
    let forwardingEnabled: Bool?
    let fullBypassActive: Bool?
    let portalCleared: Bool?
    let currentStopGeneration: UInt64?
    let currentTransitionGeneration: UInt64?
    let currentLifecycleGeneration: UInt64?
    let callbackLifecycleGeneration: UInt64?
    let acceptingCallbacks: Bool?
    let isStopping: Bool?
    let resolverRunning: Bool?
    let captiveBypassEnabled: Bool?
    let intentStopGeneration: UInt64?
    let intentTransitionGeneration: UInt64?
    let capturedStopGeneration: UInt64?
    let capturedTransitionGeneration: UInt64?
    let capturedResolverRunning: Bool?
    let capturedForwardingEnabled: Bool?
    let currentResolverRunning: Bool?
    let currentForwardingEnabled: Bool?
    let expectedGeneration: UInt64?
    let currentGeneration: UInt64?
    let stopGenerationMatches: Bool?
    let transitionGenerationMatches: Bool?
    let bypassAlreadyActive: Bool?
    let fullBypassAuthorized: Bool?

    enum CodingKeys: String, CodingKey {
        case op
        case forwardingEnabled = "forwarding_enabled"
        case fullBypassActive = "full_bypass_active"
        case portalCleared = "portal_cleared"
        case currentStopGeneration = "current_stop_generation"
        case currentTransitionGeneration = "current_transition_generation"
        case currentLifecycleGeneration = "current_lifecycle_generation"
        case callbackLifecycleGeneration = "callback_lifecycle_generation"
        case acceptingCallbacks = "accepting_callbacks"
        case isStopping = "is_stopping"
        case resolverRunning = "resolver_running"
        case captiveBypassEnabled = "captive_bypass_enabled"
        case intentStopGeneration = "intent_stop_generation"
        case intentTransitionGeneration = "intent_transition_generation"
        case capturedStopGeneration = "captured_stop_generation"
        case capturedTransitionGeneration = "captured_transition_generation"
        case capturedResolverRunning = "captured_resolver_running"
        case capturedForwardingEnabled = "captured_forwarding_enabled"
        case currentResolverRunning = "current_resolver_running"
        case currentForwardingEnabled = "current_forwarding_enabled"
        case expectedGeneration = "expected_generation"
        case currentGeneration = "current_generation"
        case stopGenerationMatches = "stop_generation_matches"
        case transitionGenerationMatches = "transition_generation_matches"
        case bypassAlreadyActive = "bypass_already_active"
        case fullBypassAuthorized = "full_bypass_authorized"
    }
}

private struct ForwardingTransitionBaseline: Decodable, Equatable {
    let action: String?
    let accepted: Bool?
    let stopGeneration: UInt64?
    let transitionGeneration: UInt64?
    let isCurrent: Bool?
    let mayPublish: Bool?
    let nextGeneration: UInt64?

    enum CodingKeys: String, CodingKey {
        case action
        case accepted
        case stopGeneration = "stop_generation"
        case transitionGeneration = "transition_generation"
        case isCurrent = "is_current"
        case mayPublish = "may_publish"
        case nextGeneration = "next_generation"
    }
}

private struct HTTPProbeParseFixtureFile: Decodable {
    let baselineSource: String
    let vectors: [HTTPProbeParseVector]

    enum CodingKeys: String, CodingKey {
        case baselineSource = "baseline_source"
        case vectors
    }
}

private struct HTTPProbeParseVector: Decodable {
    let name: String
    let meta: HTTPProbeParseMeta
    let baseline: HTTPProbeParseBaseline
}

private struct HTTPProbeParseMeta: Decodable {
    let op: String
    let transportErrorKind: String
    let statusCode: Int?
    let bodyB64: String?

    enum CodingKeys: String, CodingKey {
        case op
        case transportErrorKind = "transport_error_kind"
        case statusCode = "status_code"
        case bodyB64 = "body_b64"
    }
}

private struct HTTPProbeParseBaseline: Decodable, Equatable {
    let evidence: String
}
