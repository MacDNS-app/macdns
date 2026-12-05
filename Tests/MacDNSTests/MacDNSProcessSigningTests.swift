// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Security
import SharedExtensionKit
import XCTest

final class MacDNSProcessSigningTests: XCTestCase {

    func testCanonicalPathResolvesSymlinksBeforeStandardizing() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        let realNested = root.appendingPathComponent("real/nested")
        let realSibling = root.appendingPathComponent("real/sibling")
        try FileManager.default.createDirectory(
            at: realNested,
            withIntermediateDirectories: true
        )
        try Data().write(to: realSibling)
        let link = root.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(
            at: link,
            withDestinationURL: realNested
        )
        defer { try? FileManager.default.removeItem(at: root) }

        // If standardization ran before symlink resolution, `link/..` would
        // collapse lexically to `root/sibling` instead of `root/real/sibling`.
        let pathThroughSymlinkParent = link.path + "/../sibling"
        let canonical = MacDNSProcessSigning.canonicalPath(pathThroughSymlinkParent)

        XCTAssertEqual(
            canonical,
            realSibling.resolvingSymlinksInPath().standardizedFileURL.path
        )
    }

    func testRequirementStringCoversAllRolesAndParses() {
        let teamIdentifier = "TEAMID1234"
        let expected: [MacDNSProcessRole: String] = [
            .agent:
                #"anchor apple generic and identifier "app.macdns.agent" and certificate leaf[subject.OU] = "TEAMID1234""#,
            .dnsProxy:
                #"anchor apple generic and identifier "app.macdns.dnsproxy" and certificate leaf[subject.OU] = "TEAMID1234""#,
            .contentFilter:
                #"anchor apple generic and identifier "app.macdns.contentfilter" and certificate leaf[subject.OU] = "TEAMID1234""#,
        ]

        for role in MacDNSProcessRole.allCases {
            let requirementString = MacDNSProcessSigning.requirementString(
                for: role,
                expectedTeamIdentifier: teamIdentifier
            )
            XCTAssertEqual(requirementString, expected[role])

            var requirement: SecRequirement?
            XCTAssertEqual(
                SecRequirementCreateWithString(
                    requirementString as CFString,
                    SecCSFlags(),
                    &requirement
                ),
                errSecSuccess
            )
            XCTAssertNotNil(requirement)
        }
    }

    func testResolveCanonicalPathRejectsMalformedAuditToken() {
        XCTAssertNil(MacDNSProcessSigning.resolveCanonicalPath(auditToken: Data()))
        XCTAssertNil(
            MacDNSProcessSigning.resolveCanonicalPath(auditToken: Data([0x01, 0x02, 0x03]))
        )
    }

    func testOwnTeamIdentifierReturnsNilForMissingBundle() {
        let missing = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        XCTAssertNil(MacDNSProcessSigning.ownTeamIdentifier(bundleURL: missing))
    }

    func testVerifyStaticCodeReturnsEmptyForMissingAndUnsignedPaths() throws {
        let empty = MacDNSProcessSigning.CodeSignatureInfo(
            signingIdentifier: nil,
            teamIdentifier: nil,
            signatureValid: false,
            cdHashes: []
        )

        let missingPath = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString).path
        XCTAssertEqual(
            MacDNSProcessSigning.verifyStaticCode(
                canonicalPath: missingPath,
                role: .agent,
                expectedTeamIdentifier: "TEAMID1234"
            ),
            empty
        )

        let unsignedFile = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        try Data("unsigned".utf8).write(to: unsignedFile)
        defer { try? FileManager.default.removeItem(at: unsignedFile) }

        XCTAssertEqual(
            MacDNSProcessSigning.verifyStaticCode(
                canonicalPath: unsignedFile.path,
                role: .agent,
                expectedTeamIdentifier: "TEAMID1234"
            ),
            empty
        )
    }

    func testVerifyStaticCodePreservesMetadataWhenRequirementFailsToParse() {
        let info = MacDNSProcessSigning.verifyStaticCode(
            canonicalPath: "/usr/bin/true",
            role: .agent,
            expectedTeamIdentifier: #"BAD"QUOTE"#
        )

        XCTAssertEqual(info.signingIdentifier, "com.apple.true")
        XCTAssertFalse(info.signatureValid)
        XCTAssertFalse(info.cdHashes.isEmpty)
    }

    func testVerifyStaticCodeRejectsMismatchedSignedBinary() {
        let info = MacDNSProcessSigning.verifyStaticCode(
            canonicalPath: "/usr/bin/true",
            role: .agent,
            expectedTeamIdentifier: "TEAMID1234"
        )

        XCTAssertEqual(info.signingIdentifier, "com.apple.true")
        XCTAssertFalse(info.signatureValid)
        XCTAssertFalse(info.cdHashes.isEmpty)
    }
}
