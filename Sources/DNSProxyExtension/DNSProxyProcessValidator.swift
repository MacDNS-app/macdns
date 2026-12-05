// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

#if canImport(SharedExtensionKit)
    // SPM builds this as a module for the tests. The shipped providers compile
    // the same files directly (see Package.swift).
    import SharedExtensionKit
#endif

struct DNSProxyProcessCacheKey: Hashable {
    let pid: Int32
    let pidVersion: Int32
    let sourceIdentifier: Data
    let resolvedRole: DNSProxyProcessRole?
    let claimedSigningIdentifier: String
}

typealias DNSProxyValidationCache = MacDNSValidationCache<DNSProxyProcessCacheKey>

/// Verifies that a flow's source process really is a MacDNS component.
///
/// Runs once per flow during admission, never on the DNS packet hot path.
/// Results are cached by audit-token identity, resolved role, claimed identity,
/// and the OS-supplied source identifier so PID reuse cannot inherit a previous
/// decision.
final class DNSProxyProcessValidator {

    private let cache: DNSProxyValidationCache
    private let expectedTeamIdentifier: String?

    init(
        expectedTeamIdentifier: String? = nil,
        cacheCapacity: Int = 256
    ) {
        self.expectedTeamIdentifier =
            expectedTeamIdentifier ?? MacDNSProcessSigning.ownTeamIdentifier()
        self.cache = Self.makeCache(maxEntries: cacheCapacity)
    }

    /// A negative verdict can come from one transient Security-framework
    /// failure, so it expires and the next flow validates again.
    static func makeCache(
        maxEntries: Int,
        now: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }
    ) -> DNSProxyValidationCache {
        DNSProxyValidationCache(maxEntries: maxEntries, negativeTTL: 1, now: now)
    }

    /// Returns true only when the source process is a verified MacDNS binary.
    ///
    /// Returns false when identity cannot be proven. The caller then treats the
    /// flow as ordinary DNS traffic rather than dropping it.
    func isPassthrough(
        claimedSigningIdentifier: String,
        auditToken: Data?,
        sourceUniqueIdentifier: Data?
    ) -> Bool {
        guard let expectedTeamIdentifier else { return false }
        guard let auditToken,
            let identity = MacDNSAuditTokenIdentity(auditToken: auditToken)
        else {
            return false
        }
        guard let sourceUniqueIdentifier else { return false }

        let canonicalPath = MacDNSProcessSigning.resolveCanonicalPath(auditToken: auditToken)
        let resolvedRole = canonicalPath.flatMap {
            DNSProxyBypassableRoles.role(forCanonicalPath: $0)
        }

        let key = DNSProxyProcessCacheKey(
            pid: identity.pid,
            pidVersion: identity.pidVersion,
            sourceIdentifier: sourceUniqueIdentifier,
            resolvedRole: resolvedRole,
            claimedSigningIdentifier: claimedSigningIdentifier
        )
        if let cached = cache.value(for: key) {
            return cached
        }

        let evidence = gatherEvidence(
            claimedSigningIdentifier: claimedSigningIdentifier,
            canonicalPath: canonicalPath,
            resolvedRole: resolvedRole,
            sourceUniqueIdentifier: sourceUniqueIdentifier,
            expectedTeamIdentifier: expectedTeamIdentifier
        )
        let trusted = DNSProxyIdentityPolicy.isPassthrough(
            evidence: evidence,
            expectedTeamIdentifier: expectedTeamIdentifier
        )
        cache.insert(trusted, for: key)

        return trusted
    }

    static func requirementString(
        for role: DNSProxyProcessRole,
        expectedTeamIdentifier: String
    ) -> String {
        MacDNSProcessSigning.requirementString(
            for: role,
            expectedTeamIdentifier: expectedTeamIdentifier
        )
    }

    private func gatherEvidence(
        claimedSigningIdentifier: String,
        canonicalPath: String?,
        resolvedRole: DNSProxyProcessRole?,
        sourceUniqueIdentifier: Data,
        expectedTeamIdentifier: String
    ) -> DNSProxyPassthroughEvidence {
        guard let canonicalPath, let role = resolvedRole else {
            return DNSProxyPassthroughEvidence(
                claimedSigningIdentifier: claimedSigningIdentifier,
                hasAuditToken: true,
                resolvedRole: resolvedRole,
                staticSigningIdentifier: nil,
                staticTeamIdentifier: nil,
                staticCodeValid: false,
                sourceCDHashMatches: false
            )
        }

        let signature = MacDNSProcessSigning.verifyStaticCode(
            canonicalPath: canonicalPath,
            role: role,
            expectedTeamIdentifier: expectedTeamIdentifier
        )
        return DNSProxyPassthroughEvidence(
            claimedSigningIdentifier: claimedSigningIdentifier,
            hasAuditToken: true,
            resolvedRole: role,
            staticSigningIdentifier: signature.signingIdentifier,
            staticTeamIdentifier: signature.teamIdentifier,
            staticCodeValid: signature.signatureValid,
            sourceCDHashMatches: signature.cdHashes.contains(sourceUniqueIdentifier)
        )
    }
}
