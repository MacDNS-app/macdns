// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import CryptoKit
import Foundation
import Shared
import XCTest

@testable import MacDNS
@testable import MacDNSAgent

/// Gate 2A characterization of the `state.json` persistence engine (Fatia 1C).
///
/// `Tests/Fixtures/state-golden/*.json` are the 23 golden files of the matrix,
/// each a set of runs of the store ops against one `state.json`.
/// `Tests/Fixtures/config-abi/store-<op>.json` hold the vectors of each
/// `dns_config_store_json` op. Every vector carries the `baseline` column, what
/// the Swift persistence code does today, and an `approved` column where the
/// Rust port must differ. `Tests/Fixtures/config-abi/README.md` defines the
/// formats.
///
/// This class checks the `baseline` column against the Swift code through
/// `StateStoreSwiftOracle`. An op in `StateStoreSwiftOracle.dictionaryFacadeOps`
/// is checked against `approved` through its Swift facade. An op listed in
/// `StateStoreSwiftOracle.rustOps`
/// has no Swift implementation left: its vectors run through
/// `dns_config_store_json` with the fixture's own bytes, because a Foundation
/// decode would round the decision 6 numbers before the op sees them, and are
/// checked against `approved` (else `baseline`). `cargo test -p macdns-config`
/// checks `approved` (else `baseline`) for every op the port registers.
final class StateStoreCharacterizationTests: XCTestCase {
    static let goldenNames = [
        "v1-full", "v1-unknown-fields", "v1-large-int-deep", "v1-depth-511", "v1-depth-512",
        "v1-decimal-revisions", "v1-dup-keys-v1-first", "v1-serde-private-key", "v1-utf16-bom",
        "v2-future", "v2-float-future", "v2-trailing-comma", "v2-sci-future",
        "v2-leading-zero-sci-future", "v2-decimal-i64max-future", "v2-dup-keys-v2-first",
        "v2-bomless-utf16le", "v2-bomless-utf16be", "v2-bomless-utf32le", "v2-bomless-utf32be",
        "corrupt-truncated", "schema-zero", "malformed-policy",
    ]

    static let storeFixtures = [
        "load_raw", "load_and_validate_state_file", "build_full_config_read_response",
        "compare_key_subset", "schema_compatibility", "revision_extract",
        "extract_persisted_revision", "revision_canonical_payload", "revision_classify_documents",
        "recovery_decision", "normalize_full_config", "strip_blocklist",
        "validate_history_settings", "validate_allowlist", "write_atomic",
        "cas_save_app_fallback", "rollback_config", "bootstrap_state", "prepare_full_config_save",
        "full_config_transaction",
    ]

    func testTheGoldenDirectoryHoldsExactlyTheMatrixFiles() throws {
        let names = try FileManager.default.contentsOfDirectory(atPath: StateFixture.goldenDirectory().path)
            .filter { $0.hasSuffix(".json") }
            .map { String($0.dropLast(".json".count)) }
        XCTAssertEqual(Set(names), Set(Self.goldenNames))
        XCTAssertEqual(Self.goldenNames.count, 23)
    }

    func testGoldenFiles() throws {
        for name in Self.goldenNames {
            let fixture = try StateFixture.golden(name)
            XCTAssertEqual(fixture.vectors.count, 8, name)
            try check(fixture)
        }
    }

    /// The decision 6 numbers of `v1-decimal-revisions`: what Foundation writes
    /// after one read (`baseline_read_text`) and after the XPC hop, which
    /// reads and writes once more (`baseline_xpc_text`). The revision of
    /// `configRevision: 1e16` comes from the core now, so it is the approved
    /// one even after a Foundation decode.
    func testDecisionSixVectorsKeepTheirFoundationBaseline() throws {
        let url = StateFixture.goldenDirectory().appendingPathComponent("v1-decimal-revisions.json")
        let root = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let decision6 = try XCTUnwrap(root["decision6"] as? [String: Any])
        let vectors = try XCTUnwrap(decision6["vectors"] as? [[String: Any]])
        XCTAssertEqual(vectors.count, 12)
        func roundTrip(_ text: String) throws -> String {
            let value = try JSONSerialization.jsonObject(with: Data("[\(text)]".utf8))
            let written = String(decoding: try JSONSerialization.data(withJSONObject: value), as: UTF8.self)
            return String(written.dropFirst().dropLast())
        }
        for vector in vectors {
            let input = try XCTUnwrap(vector["input"] as? String)
            let read = try roundTrip(input)
            XCTAssertEqual(read, vector["baseline_read_text"] as? String, input)
            XCTAssertEqual(try roundTrip(read), vector["baseline_xpc_text"] as? String, input)
        }
        let revision = try XCTUnwrap(decision6["config_revision"] as? [String: Any])
        let document = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(#"{"configRevision":1e16}"#.utf8)) as? [String: Any]
        )
        XCTAssertEqual(
            NSNumber(value: ConfigRevisionPolicy.revision(from: document)),
            revision["approved_extracted_revision"] as? NSNumber
        )
    }

    func testLoadRaw() throws { try checkStore("load_raw") }
    func testLoadAndValidateStateFile() throws { try checkStore("load_and_validate_state_file") }
    func testBuildFullConfigReadResponse() throws { try checkStore("build_full_config_read_response") }
    func testCompareKeySubset() throws { try checkStore("compare_key_subset") }
    func testSchemaCompatibility() throws { try checkStore("schema_compatibility") }
    func testRevisionExtract() throws { try checkStore("revision_extract") }
    func testExtractPersistedRevision() throws { try checkStore("extract_persisted_revision") }
    func testRevisionCanonicalPayload() throws { try checkStore("revision_canonical_payload") }
    func testRevisionClassifyDocuments() throws { try checkStore("revision_classify_documents") }
    func testRecoveryDecision() throws { try checkStore("recovery_decision") }
    func testNormalizeFullConfig() throws { try checkStore("normalize_full_config") }
    func testStripBlocklist() throws { try checkStore("strip_blocklist") }
    func testValidateHistorySettings() throws { try checkStore("validate_history_settings") }
    func testValidateAllowlist() throws { try checkStore("validate_allowlist") }
    func testWriteAtomic() throws { try checkStore("write_atomic") }
    func testCASSaveAppFallback() throws { try checkStore("cas_save_app_fallback") }
    func testRollbackConfig() throws { try checkStore("rollback_config") }
    func testBootstrapState() throws { try checkStore("bootstrap_state") }
    func testPrepareFullConfigSave() throws { try checkStore("prepare_full_config_save") }
    func testFullConfigTransaction() throws { try checkStore("full_config_transaction") }

    /// A vector filed under the wrong fixture would test another op than its
    /// file claims.
    func testEveryVectorNamesTheOpOfItsFile() throws {
        for op in Self.storeFixtures {
            let fixture = try StateFixture.store(op)
            XCTAssertEqual(fixture.op, op)
            XCTAssertFalse(fixture.vectors.isEmpty, op)
            for vector in fixture.vectors {
                let ops = vector.steps.map { $0.meta["op"] as? String ?? "" }
                if op == "full_config_transaction" {
                    XCTAssertEqual(ops.first, "prepare_full_config_save", vector.name)
                } else {
                    XCTAssertEqual(ops, [op], "\(op)/\(vector.name)")
                }
            }
        }
    }

    /// CTO decision (b) of 1B: reading `state.json` must keep a leading
    /// U+FEFF in string values. `StateFileLock.load` parses with
    /// `JSONSerialization`, which drops it, raw or escaped. The App's reads
    /// no longer go through it (`FullConfigReadBoundaryTests`).
    func testStateFileLockDropsALeadingByteOrderMarkFromStrings() throws {
        let sandbox = try StateSandbox(test: self)
        let raw = "{\"raw\":\"\u{FEFF}x\",\"escaped\":\"\\ufeffy\"}"
        try Data(raw.utf8).write(to: sandbox.stateFile)
        guard case .valid(let document) = StateFileLock.load(stateFile: sandbox.stateFile) else {
            return XCTFail("state.json not read")
        }
        XCTAssertEqual(document["raw"] as? String, "x")
        XCTAssertEqual(document["escaped"] as? String, "y")
    }

    /// CTO decision (a) of 1B: the reply `build_full_config_read_response`
    /// builds for the 700 000-number document keeps each number as the file
    /// wrote it, so it stays near the file's 16.1 MB instead of Foundation's
    /// 102 MB. `DNSPolicyStructuralGate5Tests` proves the bounded XPC read;
    /// this prints how the time splits between the Agent and the App.
    func testTheSevenHundredThousandNumberDocumentThroughTheReadResponse() throws {
        for (placement, size) in [("top level", 16_100_007), ("inside an entry", 16_100_132)] {
            let sandbox = try StateSandbox(test: self)
            let document = StateFixture.sevenHundredThousandNumbers(insideEntry: placement != "top level")
            XCTAssertEqual(document.count, size, placement)
            try document.write(to: sandbox.stateFile)

            let start = ContinuousClock.now
            let response = MacDNSAgent.fullConfigReadResponse(stateFile: sandbox.stateFile)
            let built = ContinuousClock.now - start
            XCTAssertEqual(response.status, .loaded, placement)
            let reply = try response.encoded()
            let decodeStart = ContinuousClock.now
            let received = try XCTUnwrap(FullConfigReadResponse.decoded(from: reply), placement)
            guard case .success(let authoritative) = received.authoritativeResult else {
                return XCTFail("\(placement): the App could not read the reply")
            }
            let decoded = ContinuousClock.now - decodeStart
            XCTAssertNotNil(authoritative.displayConfig[placement == "top level" ? "k" : "customZones"], placement)
            let configBytes = try XCTUnwrap(response.configJSON, placement).count
            XCTAssertLessThan(configBytes, size + 1024, placement)
            print(
                "700k \(placement): Agent built the reply in \(built), App decoded it in \(decoded); "
                    + "configJSON \(configBytes) B, encoded reply \(reply.count) B"
            )
        }
    }

    // MARK: - Checking

    private func checkStore(_ op: String) throws {
        let fixture = try StateFixture.store(op)
        XCTAssertEqual(fixture.baselineSource, "swift", op)
        try check(fixture)
    }

    private func check(_ fixture: StateFixture) throws {
        for vector in fixture.vectors {
            let label = "\(fixture.label)/\(vector.name)"
            let observed = try StateStoreSwiftOracle.run(vector, test: self)
            XCTAssertEqual(observed.count, vector.steps.count, label)
            for (index, (step, result)) in zip(vector.steps, observed).enumerated() {
                let stepLabel = vector.steps.count > 1 ? "\(label) step \(index)" : label
                let op = step.meta["op"] as? String ?? ""
                let rust = StateStoreSwiftOracle.rustOps.contains(op)
                let approved = rust || StateStoreSwiftOracle.approvedThroughFacade(op: op, vector: vector.name)
                var expected = approved ? (step.approved ?? step.baseline) : step.baseline
                var actual = result.data
                if rust {
                    // README: outside a Swift baseline, documents compare as
                    // exact JSON values, not as text.
                    actual = StateStoreSwiftOracle.exactDocuments(actual)
                    expected = StateStoreSwiftOracle.exactDocuments(expected)
                }
                XCTAssertTrue(
                    ConfigABIJSON.matches(actual: actual, expected: expected),
                    "\(stepLabel): got \(ConfigABIJSON.text(result.data)), expected \(ConfigABIJSON.text(expected))"
                )
                if var files = rust ? (step.approvedFilesAfter ?? step.baselineFilesAfter) : step.baselineFilesAfter {
                    // `{"json": s}`: the file holds the value of `s`, whatever
                    // its layout, compared as the core reads both.
                    for (name, spec) in files {
                        guard let text = (spec as? [String: Any])?["json"] as? String else { continue }
                        let same = result.canonicalFiles[name].map { $0 == StateStoreSwiftOracle.canonicalText(ofJSON: text) }
                        XCTAssertEqual(same, true, "\(stepLabel) file \(name) does not hold \(text.prefix(200))")
                        files[name] = result.filesAfter[name] ?? NSNull()
                    }
                    XCTAssertTrue(
                        ConfigABIJSON.matches(actual: result.filesAfter, expected: files),
                        "\(stepLabel) files: got \(ConfigABIJSON.text(result.filesAfter)), expected \(ConfigABIJSON.text(files))"
                    )
                }
            }
        }
    }
}

// MARK: - Fixture

struct StateFixture {
    struct Step {
        let meta: [String: Any]
        let doc1: [String: Any]?
        let doc2: [String: Any]?
        let baseline: [String: Any]
        let baselineFilesAfter: [String: Any]?
        let approved: [String: Any]?
        let approvedFilesAfter: [String: Any]?
    }

    struct Vector {
        let name: String
        let files: [String: Any]
        let steps: [Step]
    }

    let label: String
    let op: String?
    let baselineSource: String?
    let vectors: [Vector]

    static func fixturesDirectory(file: StaticString = #filePath) -> URL {
        URL(fileURLWithPath: "\(file)").deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Fixtures")
    }

    static func goldenDirectory() -> URL {
        fixturesDirectory().appendingPathComponent("state-golden")
    }

    static func golden(_ name: String) throws -> StateFixture {
        let root = try object(at: goldenDirectory().appendingPathComponent("\(name).json"))
        XCTAssertEqual(root["name"] as? String, name)
        let input = try XCTUnwrap(root["input"] as? [String: Any], name)
        return StateFixture(
            label: name,
            op: nil,
            baselineSource: nil,
            vectors: try XCTUnwrap(root["runs"] as? [[String: Any]], name).map {
                try vector($0, files: ["state.json": input])
            }
        )
    }

    static func store(_ op: String) throws -> StateFixture {
        let root = try object(at: fixturesDirectory().appendingPathComponent("config-abi/store-\(op).json"))
        return StateFixture(
            label: op,
            op: root["op"] as? String,
            baselineSource: root["baseline_source"] as? String,
            vectors: try XCTUnwrap(root["vectors"] as? [[String: Any]], op).map { try vector($0, files: nil) }
        )
    }

    private static func object(at url: URL) throws -> [String: Any] {
        try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any], url.path)
    }

    private static func vector(_ raw: [String: Any], files: [String: Any]?) throws -> Vector {
        let name = try XCTUnwrap(raw["name"] as? String)
        let rawSteps = (raw["steps"] as? [[String: Any]]) ?? [raw]
        return Vector(
            name: name,
            files: files ?? (raw["files"] as? [String: Any] ?? [:]),
            steps: try rawSteps.map { step in
                Step(
                    meta: try XCTUnwrap(step["meta"] as? [String: Any], name),
                    doc1: step["doc1"] as? [String: Any],
                    doc2: step["doc2"] as? [String: Any],
                    baseline: try XCTUnwrap(step["baseline"] as? [String: Any], "\(name): no baseline"),
                    baselineFilesAfter: step["baseline_files_after"] as? [String: Any],
                    approved: step["approved"] as? [String: Any],
                    approvedFilesAfter: step["approved_files_after"] as? [String: Any]
                )
            }
        )
    }

    /// The bytes a part spec stands for: `{"text": s}`, `{"hex": h}`,
    /// `{"generate": {prefix, fill, suffix, total_bytes}}` or
    /// `{"repeat": {prefix, item, count, suffix}}` (items joined by commas).
    static func bytes(_ spec: [String: Any]) throws -> Data {
        if let text = spec["text"] as? String { return Data(text.utf8) }
        if let hex = spec["hex"] as? String { return try XCTUnwrap(Data(hexString: hex), "bad hex") }
        if let repeated = spec["repeat"] as? [String: Any] {
            let item = try XCTUnwrap(repeated["item"] as? String)
            let count = try XCTUnwrap(repeated["count"] as? Int)
            let prefix = try XCTUnwrap(repeated["prefix"] as? String)
            let suffix = try XCTUnwrap(repeated["suffix"] as? String)
            return Data((prefix + Array(repeating: item, count: count).joined(separator: ",") + suffix).utf8)
        }
        let generate = try XCTUnwrap(spec["generate"] as? [String: Any], "unknown part \(spec)")
        let prefix = Data(try XCTUnwrap(generate["prefix"] as? String).utf8)
        let suffix = Data(try XCTUnwrap(generate["suffix"] as? String).utf8)
        let fill = try XCTUnwrap((generate["fill"] as? String)?.utf8.first)
        let total = try XCTUnwrap(generate["total_bytes"] as? Int)
        var data = prefix
        data.append(Data(repeating: fill, count: total - prefix.count - suffix.count))
        data.append(suffix)
        return data
    }

    /// The 1B Gate 5 document: 700 000 copies of `100000000000000000e127`.
    static func sevenHundredThousandNumbers(insideEntry: Bool) -> Data {
        let prefix =
            insideEntry
            ? #"{"customZones":[{"id":"abcdefab-cdef-abcd-efab-000000000001","domain":"corp.example","forwardIP":"10.0.0.53","enabled":true,"k":["#
            : #"{"k":["#
        let suffix = insideEntry ? "]}]}" : "]}"
        let element = Data("100000000000000000e127".utf8)
        var data = Data(prefix.utf8)
        for index in 0..<700_000 {
            if index > 0 { data.append(UInt8(ascii: ",")) }
            data.append(element)
        }
        data.append(contentsOf: suffix.utf8)
        return data
    }
}

extension Data {
    fileprivate init?(hexString: String) {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(hexString.count / 2)
        var index = hexString.startIndex
        while index < hexString.endIndex {
            let next = hexString.index(index, offsetBy: 2, limitedBy: hexString.endIndex) ?? hexString.endIndex
            guard let byte = UInt8(hexString[index..<next], radix: 16) else { return nil }
            bytes.append(byte)
            index = next
        }
        self.init(bytes)
    }
}

// MARK: - Sandbox

/// A temporary directory holding the files of one vector. `filesAfter`
/// reports the directory in the fixture's `files_after` form.
struct StateSandbox {
    static let timestampPlaceholder = "@TIMESTAMP@"
    static let inlineLimit = 64 * 1024

    let directory: URL
    var stateFile: URL { directory.appendingPathComponent("state.json") }

    init(test: XCTestCase) throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("macdns-f1c-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let directory = self.directory
        test.addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
    }

    /// Writes `files` and returns the bytes of each regular file.
    func populate(_ files: [String: Any]) throws -> [String: Data] {
        var written: [String: Data] = [:]
        for (name, rawSpec) in files.sorted(by: { $0.key < $1.key }) {
            let spec = try XCTUnwrap(rawSpec as? [String: Any], name)
            let url = directory.appendingPathComponent(name)
            if spec["directory"] as? Bool == true {
                try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
            } else if let target = spec["symlink"] as? String {
                try FileManager.default.createSymbolicLink(atPath: url.path, withDestinationPath: target)
            } else {
                let data = try StateFixture.bytes(spec)
                try data.write(to: url)
                written[name] = data
            }
        }
        return written
    }

    /// Every entry before or after the run except lock files and the
    /// blocklist projection: `"unchanged"`, `"input"` (the original
    /// `state.json` bytes under another name), `null` (absent), or the content.
    func filesAfter(before: [String: Data], names: Set<String>) throws -> [String: Any] {
        let fileManager = FileManager.default
        var all = names
        all.formUnion(try fileManager.contentsOfDirectory(atPath: directory.path))
        for subdirectory in all where !subdirectory.contains(".") {
            let url = directory.appendingPathComponent(subdirectory)
            var isDirectory: ObjCBool = false
            if fileManager.fileExists(atPath: url.path, isDirectory: &isDirectory), isDirectory.boolValue,
                let children = try? fileManager.contentsOfDirectory(atPath: url.path)
            {
                all.formUnion(children.map { "\(subdirectory)/\($0)" })
            }
        }
        var result: [String: Any] = [:]
        for name in all where !name.hasSuffix(".lock") && !name.hasSuffix("blocklist_settings.json") {
            let url = directory.appendingPathComponent(name)
            if let target = try? fileManager.destinationOfSymbolicLink(atPath: url.path) {
                result[name] = ["symlink": target]
                continue
            }
            var isDirectory: ObjCBool = false
            guard fileManager.fileExists(atPath: url.path, isDirectory: &isDirectory) else {
                result[name] = NSNull()
                continue
            }
            if isDirectory.boolValue {
                result[name] = ["directory": true]
                continue
            }
            let data = try Data(contentsOf: url)
            if before[name] == data {
                result[name] = "unchanged"
            } else if let input = before["state.json"], input == data {
                result[name] = "input"
            } else {
                result[name] = Self.content(data)
            }
        }
        return result
    }

    /// Text up to 64 KiB inline, else size and SHA-256. A top-level
    /// `timestamp` reads as the placeholder, because the Swift writers stamp
    /// the clock.
    static func content(_ data: Data) -> Any {
        guard let text = String(data: data, encoding: .utf8) else {
            guard data.count <= inlineLimit else { return digest(data) }
            return ["hex": hex(data)] as [String: Any]
        }
        let stamped = text.replacingOccurrences(
            of: #"(?m)^  "timestamp" : [-+0-9.eE]+"#,
            with: #"  "timestamp" : "# + timestampPlaceholder,
            options: .regularExpression
        )
        let normalized = Data(stamped.utf8)
        guard normalized.count <= inlineLimit else { return digest(normalized) }
        return ["text": stamped] as [String: Any]
    }

    static func digest(_ data: Data) -> [String: Any] {
        ["bytes": data.count, "sha256": hex(Data(SHA256.hash(data: data)))]
    }

    static func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}

// MARK: - Swift oracle

/// Maps each store op onto the Swift code that implements it today. Field
/// names and shapes follow `Tests/Fixtures/config-abi/README.md`. Documents
/// travel decoded as text (`document` for `document_b64`), written as
/// `JSONSerialization` writes them with sorted keys and unescaped slashes.
enum StateStoreSwiftOracle {
    /// Ops whose Swift code is a facade over the store core. Their vectors run
    /// through `dns_config_store_json` with the fixture's bytes.
    static let rustOps: Set<String> = [
        "compare_key_subset", "schema_compatibility", "revision_extract",
        "revision_canonical_payload", "revision_classify_documents",
        "load_raw", "recovery_decision", "bootstrap_state",
        "load_and_validate_state_file", "build_full_config_read_response", "extract_persisted_revision",
        "write_atomic", "cas_save_app_fallback", "rollback_config",
        "prepare_full_config_save", "commit_full_config_write", "rollback_full_config_write",
        "discard_full_config_tx",
    ]

    static let documentFields = [
        "document", "canonical_document", "ui_document", "blocklist_settings",
        "accepted_document", "rollback_document",
    ]

    /// Each document text of `data` as one exact value: keys sorted, every
    /// number as its exact decimal, every string as it is, so two texts of one
    /// value become the same text. A field the core cannot read stays.
    static func exactDocuments(_ data: [String: Any]) -> [String: Any] {
        var exact = data
        for field in documentFields {
            guard let text = data[field] as? String, let value = exactText(text) ?? sortedText(text) else { continue }
            exact[field] = value
        }
        return exact
    }

    /// `text` with keys sorted and numbers as exact decimals, through the
    /// core's `revision_canonical_payload`. The document goes in under one key
    /// of its own, so the op's removal of `configRevision` and `timestamp`
    /// never touches it.
    static func exactText(_ text: String) -> String? {
        let prefix = #"{"d":"#
        let wrapped = Data((prefix + text + "}").utf8)
        guard case .success(let answer) = ConfigOp.store(["op": "revision_canonical_payload"], doc1: wrapped),
            let payload = answer["payload"] as? String,
            payload.hasPrefix(prefix), payload.hasSuffix("}")
        else {
            return nil
        }
        return String(payload.dropFirst(prefix.count).dropLast())
    }

    /// Ops whose Swift API is a facade over the store core that takes a
    /// Foundation dictionary. Their vectors run through that facade and are
    /// checked against `approved` (else `baseline`), except the vectors in
    /// `foundationRoundedVectors`: their approved value keeps digits
    /// `JSONSerialization` already dropped when it decoded the fixture, so no
    /// dictionary facade can produce it. `cargo test -p macdns-config` checks
    /// those against the fixture's bytes.
    static let dictionaryFacadeOps: Set<String> = [
        "normalize_full_config", "validate_history_settings", "validate_allowlist",
    ]

    static let foundationRoundedVectors: Set<String> = [
        "normalize_full_config/decision 6 numbers in an unknown key"
    ]

    static func approvedThroughFacade(op: String, vector: String) -> Bool {
        dictionaryFacadeOps.contains(op) && !foundationRoundedVectors.contains("\(op)/\(vector)")
    }

    struct StepResult {
        let data: [String: Any]
        let filesAfter: [String: Any]
        /// Each file after a core step as `load_raw` reads it, for an
        /// `approved_files_after` entry written `{"json": s}`.
        let canonicalFiles: [String: String]
    }

    struct InvalidArgument: Error, CustomStringConvertible {
        let description: String
    }

    private final class Session {
        let sandbox: StateSandbox
        var transactionID = ""
        var revision: ConfigRevision = 0

        init(sandbox: StateSandbox) { self.sandbox = sandbox }
    }

    static func run(_ vector: StateFixture.Vector, test: XCTestCase) throws -> [StepResult] {
        let sandbox = try StateSandbox(test: test)
        let before = try sandbox.populate(vector.files)
        let session = Session(sandbox: sandbox)
        // `@REVISION@` is the revision the core extracts: every op that
        // takes one runs there.
        session.revision = coreRevision(sandbox.stateFile)
        var results: [StepResult] = []
        for step in vector.steps {
            let meta = substitute(step.meta, session: session)
            let data: [String: Any]
            let rust = rustOps.contains(try string(meta, "op"))
            if rust {
                let answer = try ConfigOp.store(
                    meta,
                    doc1: try step.doc1.map { try bytes($0, session: session) },
                    doc2: try step.doc2.map { try bytes($0, session: session) }
                ).get()
                if let id = answer["tx_id"] as? String { session.transactionID = id }
                data = try decodedDocuments(answer)
            } else {
                let doc1 = try step.doc1.map { try part($0, session: session) }
                let doc2 = try step.doc2.map { try part($0, session: session) }
                data = try self.data(meta: meta, doc1: doc1, doc2: doc2, session: session)
            }
            let filesAfter = try sandbox.filesAfter(before: before, names: Set(vector.files.keys))
            var canonicalFiles: [String: String] = [:]
            if rust {
                for name in filesAfter.keys {
                    canonicalFiles[name] = canonicalText(of: sandbox.directory.appendingPathComponent(name))
                }
            }
            results.append(
                StepResult(
                    data: data,
                    filesAfter: filesAfter,
                    canonicalFiles: canonicalFiles
                )
            )
        }
        return results
    }

    private static func substitute(_ meta: [String: Any], session: Session) -> [String: Any] {
        meta.mapValues { value -> Any in
            guard let text = value as? String else { return value }
            if text == "@REVISION@" { return NSNumber(value: session.revision) }
            if text == "@TX_ID@" { return session.transactionID }
            return text.replacingOccurrences(of: "@DIR@", with: session.sandbox.directory.path)
        }
    }

    /// Each `<name>_b64` member of a core answer as the fixture writes it:
    /// `<name>` holding the decoded text, or its size and SHA-256 above
    /// 64 KiB. The text is compared byte for byte, so it is never re-encoded.
    private static func decodedDocuments(_ data: [String: Any]) throws -> [String: Any] {
        var decoded = data
        for (key, value) in data where key.hasSuffix("_b64") {
            let name = String(key.dropLast("_b64".count))
            decoded.removeValue(forKey: key)
            guard let base64 = value as? String else {
                decoded[name] = value
                continue
            }
            let bytes = try XCTUnwrap(Data(base64Encoded: base64), "\(key) is not base64")
            decoded[name] =
                bytes.count <= StateSandbox.inlineLimit
                ? try XCTUnwrap(String(data: bytes, encoding: .utf8), "\(key) is not UTF-8") as Any
                : StateSandbox.digest(bytes)
        }
        return decoded
    }

    /// The bytes of a part, with `@REVISION@` in a `text` replaced.
    private static func bytes(_ spec: [String: Any], session: Session) throws -> Data {
        guard let text = spec["text"] as? String, text.contains("@REVISION@") else {
            return try StateFixture.bytes(spec)
        }
        return Data(text.replacingOccurrences(of: "@REVISION@", with: String(session.revision)).utf8)
    }

    /// The revision the core extracts from `stateFile`, 0 without one.
    private static func coreRevision(_ stateFile: URL) -> ConfigRevision {
        let meta: [String: Any] = ["op": "load_raw", "state_path": stateFile.path, "assume_locked": false]
        let answer = try? ConfigOp.store(meta).get()
        return (answer?["extracted_revision"] as? NSNumber)?.int64Value ?? 0
    }

    /// `text` with keys sorted and each number as written, through `load_raw`
    /// on a file of its own: for a document with the 513 open containers
    /// `jsonObject(with:)` reads, one more than `exactText` can wrap.
    static func sortedText(_ text: String) -> String? {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("macdns-sorted-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("state.json")
        guard (try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)) != nil,
            (try? Data(text.utf8).write(to: file)) != nil
        else {
            return nil
        }
        return loadRawText(of: file)
    }

    private static func loadRawText(of file: URL) -> String? {
        let meta: [String: Any] = ["op": "load_raw", "state_path": file.path, "assume_locked": false]
        guard let answer = try? ConfigOp.store(meta).get(),
            let encoded = answer["document_b64"] as? String,
            let bytes = Data(base64Encoded: encoded)
        else {
            return nil
        }
        return String(data: bytes, encoding: .utf8)
    }

    /// `file` as one exact value (`exactText`), read by the core's `load_raw`
    /// in whatever encoding it holds. Nil for a file the core does not read
    /// as a document.
    static func canonicalText(of file: URL) -> String? {
        loadRawText(of: file).flatMap { exactText($0) ?? $0 }
    }

    /// The fixture's `{"json": s}` as one exact value.
    static func canonicalText(ofJSON text: String) -> String? {
        exactText(text) ?? sortedText(text)
    }

    private static func part(_ spec: [String: Any], session: Session) throws -> [String: Any] {
        let data = try bytes(spec, session: session)
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw InvalidArgument(description: "document is not a JSON object")
        }
        return object
    }

    // swiftlint:disable:next cyclomatic_complexity function_body_length
    private static func data(
        meta: [String: Any],
        doc1: [String: Any]?,
        doc2: [String: Any]?,
        session: Session
    ) throws -> [String: Any] {
        let op = try string(meta, "op")
        switch op {
        case "normalize_full_config":
            switch FullConfigNormalizationPolicy.normalization(try document(doc1), mergedWith: doc2 ?? [:]) {
            case .success(let normalized):
                return ["status": "normalized", "document": text(normalized), "reason": NSNull()]
            case .failure(.rejected):
                return ["status": "rejected", "document": NSNull(), "reason": "*"]
            case .failure(.unavailable(let reason)):
                throw InvalidArgument(description: "configuration core unavailable: \(reason)")
            }
        case "strip_blocklist":
            return ["document": text(BlocklistSettingsTransactionPolicy.configWithoutSettings(try document(doc1)))]
        case "validate_history_settings":
            return historySettings(try document(doc1))
        case "validate_allowlist":
            return try allowlist(try document(doc1))
        default:
            throw InvalidArgument(description: "no Swift implementation for \(op)")
        }
    }

    // MARK: Reads

    private static func historySettings(_ document: [String: Any]) -> [String: Any] {
        do {
            let settings = try QueryHistorySettings(config: document)
            return [
                "error": NSNull(),
                "settings": [
                    "enabled": settings.enabled,
                    "retention_days": settings.retentionDays,
                    "popular_count": settings.popularCount,
                    "popular_days": settings.popularDays,
                ],
            ]
        } catch {
            return ["error": error.localizedDescription, "settings": NSNull()]
        }
    }

    private static func allowlist(_ document: [String: Any]) throws -> [String: Any] {
        switch AgentAllowlistConfigPolicy.classify(document) {
        case .unavailable(let reason):
            throw InvalidArgument(description: "configuration core unavailable: \(reason)")
        case .missing:
            return ["status": "missing", "domains": NSNull()]
        case .invalid:
            return ["status": "invalid", "domains": NSNull()]
        case .valid(_, let domains):
            return [
                "status": "valid",
                "domains": domains.map { ["id": $0.id.uuidString, "domain": $0.domain, "enabled": $0.enabled] },
            ]
        }
    }

    // MARK: Helpers

    /// A document as compact JSON with sorted keys, or its size and SHA-256
    /// above 64 KiB.
    static func text(_ value: Any) -> Any {
        guard
            let data = try? JSONSerialization.data(
                withJSONObject: value,
                options: [.sortedKeys, .withoutEscapingSlashes, .fragmentsAllowed]
            )
        else { return "<not JSON>" }
        guard data.count <= StateSandbox.inlineLimit else { return StateSandbox.digest(data) }
        return String(decoding: data, as: UTF8.self)
    }

    private static func document(_ value: [String: Any]?) throws -> [String: Any] {
        guard let value else { throw InvalidArgument(description: "op needs a document") }
        return value
    }

    private static func string(_ meta: [String: Any], _ key: String) throws -> String {
        guard let value = meta[key] as? String else { throw InvalidArgument(description: key) }
        return value
    }
}
