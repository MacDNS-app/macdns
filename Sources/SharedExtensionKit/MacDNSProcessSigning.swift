// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation
import Security

/// Code-signing and audit-token path resolution primitives shared by both
/// NetworkExtension providers.
///
/// Compiled into both extension binaries directly (see `Sources/MacDNS/Makefile`),
/// so keep this file free of NetworkExtension and provider-specific types.
public enum MacDNSProcessSigning {

    public struct CodeSignatureInfo: Equatable {
        public let signingIdentifier: String?
        public let teamIdentifier: String?
        public let signatureValid: Bool
        public let cdHashes: [Data]

        public init(
            signingIdentifier: String?,
            teamIdentifier: String?,
            signatureValid: Bool,
            cdHashes: [Data]
        ) {
            self.signingIdentifier = signingIdentifier
            self.teamIdentifier = teamIdentifier
            self.signatureValid = signatureValid
            self.cdHashes = cdHashes
        }
    }

    /// Resolves symlinks before standardizing so symlink targets containing
    /// relative segments are canonicalized before role path matching.
    public static func canonicalPath(_ path: String) -> String {
        URL(fileURLWithPath: path)
            .resolvingSymlinksInPath()
            .standardizedFileURL.path
    }

    /// Resolves the executable path from the audit token rather than the bare
    /// PID, so a recycled PID cannot point validation at a different process.
    public static func resolveCanonicalPath(auditToken: Data) -> String? {
        guard auditToken.count == MemoryLayout<audit_token_t>.size else {
            return nil
        }
        var token = audit_token_t()
        _ = withUnsafeMutableBytes(of: &token) { raw in
            auditToken.copyBytes(to: raw)
        }

        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let length = proc_pidpath_audittoken(
            &token,
            &buffer,
            UInt32(buffer.count)
        )
        guard length > 0, let rawPath = String(validatingUTF8: buffer) else {
            return nil
        }
        return canonicalPath(rawPath)
    }

    public static func requirementString(
        for role: MacDNSProcessRole,
        expectedTeamIdentifier: String
    ) -> String {
        #"anchor apple generic and identifier "\#(role.signingIdentifier)" and certificate leaf[subject.OU] = "\#(expectedTeamIdentifier)""#
    }

    public static func ownTeamIdentifier(
        bundleURL: URL = Bundle.main.bundleURL
    ) -> String? {
        var staticCode: SecStaticCode?
        guard
            SecStaticCodeCreateWithPath(
                bundleURL as CFURL,
                SecCSFlags(),
                &staticCode
            ) == errSecSuccess,
            let staticCode
        else {
            return nil
        }
        return signingDictionary(for: staticCode)?[kSecCodeInfoTeamIdentifier as String] as? String
    }

    public static func verifyStaticCode(
        canonicalPath: String,
        role: MacDNSProcessRole,
        expectedTeamIdentifier: String
    ) -> CodeSignatureInfo {
        let empty = CodeSignatureInfo(
            signingIdentifier: nil,
            teamIdentifier: nil,
            signatureValid: false,
            cdHashes: []
        )

        var staticCode: SecStaticCode?
        guard
            SecStaticCodeCreateWithPath(
                URL(fileURLWithPath: canonicalPath) as CFURL,
                SecCSFlags(),
                &staticCode
            ) == errSecSuccess,
            let staticCode
        else {
            return empty
        }

        guard let info = signingDictionary(for: staticCode) else {
            return empty
        }

        let signingIdentifier = info[kSecCodeInfoIdentifier as String] as? String
        let teamIdentifier = info[kSecCodeInfoTeamIdentifier as String] as? String
        let cdHashes = (info[kSecCodeInfoCdHashes as String] as? [Data]) ?? []
        let requirementString = requirementString(
            for: role,
            expectedTeamIdentifier: expectedTeamIdentifier
        )

        var requirement: SecRequirement?
        guard
            SecRequirementCreateWithString(
                requirementString as CFString,
                SecCSFlags(),
                &requirement
            ) == errSecSuccess,
            let requirement
        else {
            return CodeSignatureInfo(
                signingIdentifier: signingIdentifier,
                teamIdentifier: teamIdentifier,
                signatureValid: false,
                cdHashes: cdHashes
            )
        }

        let valid =
            SecStaticCodeCheckValidity(
                staticCode,
                SecCSFlags(),
                requirement
            ) == errSecSuccess

        return CodeSignatureInfo(
            signingIdentifier: signingIdentifier,
            teamIdentifier: teamIdentifier,
            signatureValid: valid,
            cdHashes: cdHashes
        )
    }

    private static func signingDictionary(for staticCode: SecStaticCode) -> [String: Any]? {
        var information: CFDictionary?
        guard
            SecCodeCopySigningInformation(
                staticCode,
                SecCSFlags(rawValue: kSecCSSigningInformation),
                &information
            ) == errSecSuccess,
            let values = information as? [String: Any]
        else {
            return nil
        }
        return values
    }
}
