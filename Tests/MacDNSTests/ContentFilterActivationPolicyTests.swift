// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared
import XCTest

@testable import MacDNS

/// Swift approval-recovery policies for Content Filter and DNS Proxy. The
/// `ContentFilterActivationPolicy.shouldKeepEnabled` rule lives in
/// `macdns-agent` (`content_filter_should_keep_enabled`) and is pinned by
/// `AgentOpContractTests`.
final class ContentFilterActivationPolicyTests: XCTestCase {
    func testRetriesFilterEnableWhenApprovalClearsAndFilterShouldBeEnabled() {
        let policy = ContentFilterApprovalRecoveryPolicy(
            proxyNeedsApproval: false,
            filterNeedsApproval: false,
            shouldEnableContentFilter: true
        )

        XCTAssertTrue(policy.shouldRetryContentFilterEnable)
    }

    func testDoesNotRetryFilterEnableWhileApprovalStillPendingOrFilterNotNeeded() {
        XCTAssertFalse(
            ContentFilterApprovalRecoveryPolicy(
                proxyNeedsApproval: false,
                filterNeedsApproval: true,
                shouldEnableContentFilter: true
            ).shouldRetryContentFilterEnable
        )

        XCTAssertFalse(
            ContentFilterApprovalRecoveryPolicy(
                proxyNeedsApproval: false,
                filterNeedsApproval: false,
                shouldEnableContentFilter: false
            ).shouldRetryContentFilterEnable
        )
    }

    func testDoesNotRetryFilterEnableWhenRestartIsRequired() {
        let policy = ContentFilterApprovalRecoveryPolicy(
            proxyNeedsApproval: false,
            filterNeedsApproval: false,
            shouldEnableContentFilter: true,
            restartRequired: true
        )

        XCTAssertFalse(policy.shouldRetryContentFilterEnable)
    }

    func testResumesPersistedDNSIntentAfterLateProxyApproval() {
        let policy = DNSProxyApprovalRecoveryPolicy(
            resumeRequested: true,
            proxyNeedsApproval: false,
            restartRequired: false,
            runtimeDNSDesired: true,
            protectionActive: false,
            isEnablingDNS: false,
            isStoppingDNS: false
        )

        XCTAssertTrue(policy.shouldResumeDNS)
    }

    func testDoesNotResumeDNSWhileApprovalOrLifecycleOperationIsPending() {
        XCTAssertFalse(
            DNSProxyApprovalRecoveryPolicy(
                resumeRequested: true,
                proxyNeedsApproval: true,
                restartRequired: false,
                runtimeDNSDesired: true,
                protectionActive: false,
                isEnablingDNS: false,
                isStoppingDNS: false
            ).shouldResumeDNS
        )

        XCTAssertFalse(
            DNSProxyApprovalRecoveryPolicy(
                resumeRequested: true,
                proxyNeedsApproval: false,
                restartRequired: false,
                runtimeDNSDesired: false,
                protectionActive: false,
                isEnablingDNS: false,
                isStoppingDNS: true
            ).shouldResumeDNS
        )

        XCTAssertFalse(
            DNSProxyApprovalRecoveryPolicy(
                resumeRequested: true,
                proxyNeedsApproval: false,
                restartRequired: false,
                runtimeDNSDesired: true,
                protectionActive: true,
                isEnablingDNS: false,
                isStoppingDNS: false
            ).shouldResumeDNS
        )
    }
}
