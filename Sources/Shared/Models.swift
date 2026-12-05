// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import CoreFoundation
import Foundation

public enum DoHProviderID: String, Codable, CaseIterable, Equatable, Hashable, Sendable {
    case cloudflare
    case google
    case quad9

    public var displayName: String {
        switch self {
        case .cloudflare: return "Cloudflare"
        case .google: return "Google"
        case .quad9: return "Quad9"
        }
    }

    public var endpointHost: String {
        PolicyMetadata.current.dohProviderHosts[self]!
    }

    public static var defaultProviders: [DoHProviderID] {
        PolicyMetadata.current.dohDefaultProviders
    }

    /// The known ids in `rawValues`, once each and in canonical order, or the
    /// defaults when none is known. Computed by `canonicalize_doh_providers`.
    /// A core that cannot answer stops the process, like `PolicyMetadata`.
    ///
    /// `rawValues` comes from a user-writable `state.json`. Only the known ids
    /// cross the bridge, once each, so no list the file holds can push the
    /// request past the core's `meta` limit and turn input into a stop. The
    /// core still decides order and defaults. `PolicyMetadata.decode` admits
    /// only a core whose provider ids are exactly `allCases`.
    public static func canonicalized(_ rawValues: [String]) -> [DoHProviderID] {
        let op = "canonicalize_doh_providers"
        let present = Set(rawValues)
        let known = allCases.map(\.rawValue).filter(present.contains)
        let result = ConfigOp.run(["op": op, "providers": known])
            .flatMap { ConfigOp.strings($0, "providers", op: op) }
            .flatMap { ids -> Result<[DoHProviderID], ConfigOpError> in
                let providers = ids.compactMap(DoHProviderID.init(rawValue:))
                return providers.count == ids.count ? .success(providers) : .failure(.malformedExchange(op: op))
            }
        switch result {
        case .success(let providers):
            return providers
        case .failure(let error):
            // Deliberate: a bundle whose core cannot answer is damaged, like a missing linked framework.
            preconditionFailure("DoH provider canonicalization unavailable: \(error.localizedDescription)")
        }
    }
}

/// Pure Swift facade over `macdns-config`'s `doh_toggle_provider` op.
public enum DoHProviderPolicyBridge {
    public struct ToggleResult: Equatable, Sendable {
        public let providers: [DoHProviderID]
        public let changed: Bool
        public let canDeselect: Bool
    }

    public static func toggle(
        selected: [DoHProviderID],
        provider: DoHProviderID,
        dylib: CoreDylib = .shared
    ) -> ToggleResult {
        let op = "doh_toggle_provider"
        let meta: [String: Any] = [
            "op": op,
            "selected": selected.map(\.rawValue),
            "provider": provider.rawValue,
        ]
        guard case .success(let data) = ConfigOp.run(meta, dylib: dylib),
            case .success(let rawProviders) = ConfigOp.strings(data, "providers", op: op),
            case .success(let changed) = ConfigOp.boolean(data, "changed", op: op),
            case .success(let canDeselect) = ConfigOp.boolean(data, "can_deselect", op: op)
        else {
            return ToggleResult(providers: selected, changed: false, canDeselect: false)
        }
        let parsed = rawProviders.compactMap(DoHProviderID.init(rawValue:))
        guard parsed.count == rawProviders.count else {
            return ToggleResult(providers: selected, changed: false, canDeselect: false)
        }
        return ToggleResult(providers: parsed, changed: changed, canDeselect: canDeselect)
    }
}

/// Pure Swift facade over `macdns-config`'s `allowlist_domain_status` op.
public enum AllowlistPolicyBridge {
    public struct DomainStatus: Equatable, Sendable {
        public let valid: Bool
        public let isCovered: Bool
        public let matchingEntryIndex: Int?

        public static let invalid = DomainStatus(
            valid: false,
            isCovered: false,
            matchingEntryIndex: nil
        )
    }

    public static func domainStatus(
        domain: String,
        entries: [AllowedDomain],
        dylib: CoreDylib = .shared
    ) -> DomainStatus {
        let op = "allowlist_domain_status"
        let payload: [String: Any] = [
            "entries": entries.map { ["domain": $0.domain, "enabled": $0.enabled] as [String: Any] }
        ]
        guard let doc1 = try? JSONSerialization.data(withJSONObject: payload),
            case .success(let data) = ConfigOp.run(
                ["op": op, "domain": domain],
                doc1: doc1,
                dylib: dylib
            ),
            case .success(let valid) = ConfigOp.boolean(data, "valid", op: op),
            case .success(let isCovered) = ConfigOp.boolean(data, "is_covered", op: op),
            case .success(let matchingIndex) = ConfigOp.nullableInteger(
                data, "matching_entry_index", op: op
            )
        else {
            return .invalid
        }
        return DomainStatus(
            valid: valid,
            isCovered: isCovered,
            matchingEntryIndex: matchingIndex
        )
    }
}

public enum DoHDispatchMode: String, Codable, CaseIterable, Equatable, Hashable {
    case parallel
    case staggeredParallel
    case sequentialTimeout

    public var displayName: String {
        switch self {
        case .parallel: return "Parallel"
        case .staggeredParallel: return "Staggered"
        case .sequentialTimeout: return "Sequential"
        }
    }

    public static var defaultMode: DoHDispatchMode {
        PolicyMetadata.current.dohDefaultDispatchMode
    }
}

// MARK: - DNS Rebinding Protection Models

public enum RebindingRangeID: String, Codable, CaseIterable, Equatable, Hashable, Sendable, Identifiable {
    case private10 = "rfc1918_10"
    case private172 = "rfc1918_172"
    case private192 = "rfc1918_192"
    case cgnat = "cgnat"
    case loopback = "loopback"
    case linkLocal = "link_local"
    case ipv6Ula = "ipv6_ula"
    case specialUse = "special_use"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .private10: return "Private 10.0.0.0/8"
        case .private172: return "Private 172.16.0.0/12"
        case .private192: return "Private 192.168.0.0/16"
        case .cgnat: return "Carrier-Grade NAT 100.64.0.0/10"
        case .loopback: return "Loopback"
        case .linkLocal: return "Link-Local"
        case .ipv6Ula: return "IPv6 Unique Local"
        case .specialUse: return "Special-Use & Reserved"
        }
    }

    public var detail: String {
        switch self {
        case .private10: return "Corporate networks, VPNs, and private clouds (RFC 1918)."
        case .private172: return "Docker, private networks, and internal subnets (RFC 1918)."
        case .private192: return "Home and office routers and LAN devices (RFC 1918)."
        case .cgnat: return "ISP shared space and overlay networks like Tailscale (RFC 6598)."
        case .loopback: return "This Mac only (127.0.0.0/8, ::1)."
        case .linkLocal: return "Auto-configured local addresses (169.254.0.0/16, fe80::/10)."
        case .ipv6Ula: return "Private IPv6 networks (fc00::/7, RFC 4193)."
        case .specialUse:
            return
                "Unspecified, broadcast, documentation, and reserved space (0.0.0.0, ::, 255.255.255.255, TEST-NET, 240/4)."
        }
    }

    public static var canonicalOrder: [RebindingRangeID] {
        PolicyMetadata.current.rebindingRanges
    }

    public static var defaultBlockedRanges: [RebindingRangeID] {
        PolicyMetadata.current.rebindingDefaultBlockedRanges
    }
}

/// Pure Swift facade over `macdns-config`'s DNS rebinding ops
/// (`rebinding_parse_settings`, `rebinding_domain_status`). Every rule lives
/// in Rust, and any bridge failure fails closed.
public enum RebindingPolicyBridge {
    public struct ParsedSettings: Equatable, Sendable {
        public let enabled: Bool
        public let blockedRanges: Set<RebindingRangeID>
        public let allowedDomains: [AllowedDomain]

        public static var failClosed: ParsedSettings {
            ParsedSettings(
                enabled: PolicyMetadata.current.rebindingDefaultEnabled,
                blockedRanges: Set(RebindingRangeID.defaultBlockedRanges),
                allowedDomains: []
            )
        }
    }

    public struct DomainStatus: Equatable, Sendable {
        public let valid: Bool
        public let isCovered: Bool
        public let matchingEntryIndex: Int?
        public let targetDomain: String?
        public let nextDomainToAllow: String?

        public static let invalid = DomainStatus(
            valid: false,
            isCovered: false,
            matchingEntryIndex: nil,
            targetDomain: nil,
            nextDomainToAllow: nil
        )
    }

    public static func parseSettings(
        from config: [String: Any],
        dylib: CoreDylib = .shared
    ) -> ParsedSettings {
        var subset: [String: Any] = [:]
        for key in ["rebindingProtectionEnabled", "rebindingBlockedRanges", "rebindingAllowedDomains"] {
            if let value = config[key] {
                subset[key] = value
            }
        }
        guard JSONSerialization.isValidJSONObject(subset),
            let doc1 = try? JSONSerialization.data(withJSONObject: subset),
            case .success(let data) = ConfigOp.run(["op": "rebinding_parse_settings"], doc1: doc1, dylib: dylib),
            case .success(let enabled) = ConfigOp.boolean(data, "enabled", op: "rebinding_parse_settings"),
            case .success(let rangeIDs) = ConfigOp.strings(data, "blocked_ranges", op: "rebinding_parse_settings"),
            let rawDomains = data["allowed_domains"] as? [[String: Any]]
        else {
            return .failClosed
        }
        let parsedRanges = rangeIDs.compactMap(RebindingRangeID.init(rawValue:))
        guard parsedRanges.count == rangeIDs.count else {
            return .failClosed
        }
        var allowed: [AllowedDomain] = []
        allowed.reserveCapacity(rawDomains.count)
        for entry in rawDomains {
            guard let idStr = entry["id"] as? String,
                let id = UUID(uuidString: idStr),
                let domain = entry["domain"] as? String,
                case .success(let entryEnabled) = ConfigOp.boolean(
                    entry, "enabled", op: "rebinding_parse_settings"
                )
            else {
                return .failClosed
            }
            allowed.append(AllowedDomain(id: id, domain: domain, enabled: entryEnabled))
        }
        return ParsedSettings(
            enabled: enabled,
            blockedRanges: Set(parsedRanges),
            allowedDomains: allowed
        )
    }

    public static func domainStatus(
        domain: String,
        blockRule: String = "",
        entries: [AllowedDomain],
        dylib: CoreDylib = .shared
    ) -> DomainStatus {
        let payload: [String: Any] = [
            "entries": entries.map { ["domain": $0.domain, "enabled": $0.enabled] as [String: Any] }
        ]
        guard let doc1 = try? JSONSerialization.data(withJSONObject: payload),
            case .success(let data) = ConfigOp.run(
                ["op": "rebinding_domain_status", "domain": domain, "block_rule": blockRule],
                doc1: doc1,
                dylib: dylib
            ),
            case .success(let valid) = ConfigOp.boolean(data, "valid", op: "rebinding_domain_status"),
            case .success(let isCovered) = ConfigOp.boolean(data, "is_covered", op: "rebinding_domain_status"),
            case .success(let matchingIndex) = ConfigOp.nullableInteger(
                data, "matching_entry_index", op: "rebinding_domain_status"
            ),
            case .success(let targetDomain) = ConfigOp.nullableString(
                data, "target_domain", op: "rebinding_domain_status"
            ),
            case .success(let nextDomainToAllow) = ConfigOp.nullableString(
                data, "next_domain_to_allow", op: "rebinding_domain_status"
            )
        else {
            return .invalid
        }
        return DomainStatus(
            valid: valid,
            isCovered: isCovered,
            matchingEntryIndex: matchingIndex,
            targetDomain: targetDomain,
            nextDomainToAllow: nextDomainToAllow
        )
    }
}

// MARK: - Forward Zone Model
public struct ForwardZone: Identifiable, Codable, Equatable {
    public let id: UUID
    public var domain: String
    public var forwardIP: String
    public var enabled: Bool

    public init(id: UUID = UUID(), domain: String, forwardIP: String, enabled: Bool = true) {
        self.id = id
        self.domain = domain
        self.forwardIP = forwardIP
        self.enabled = enabled
    }

    /// Byte-exact, because `state.json` keeps the text the user typed and an
    /// edit that changes only its bytes must be saved. `String ==` treats
    /// canonically equivalent text, such as U+212A KELVIN SIGN and `K`, as equal.
    public static func == (lhs: ForwardZone, rhs: ForwardZone) -> Bool {
        lhs.id == rhs.id && lhs.enabled == rhs.enabled
            && lhs.domain.utf8.elementsEqual(rhs.domain.utf8)
            && lhs.forwardIP.utf8.elementsEqual(rhs.forwardIP.utf8)
    }
}

// MARK: - DNS Override Model
public struct DNSOverride: Identifiable, Codable, Equatable {
    public let id: UUID
    public var domain: String
    public var value: String
    public var qtype: String
    public var enabled: Bool

    public init(id: UUID = UUID(), domain: String, value: String, qtype: String, enabled: Bool = true) {
        self.id = id
        self.domain = domain
        self.value = value
        self.qtype = qtype
        self.enabled = enabled
    }

    /// Byte-exact, like `ForwardZone ==`. A TXT value changes the DNS answer
    /// with its bytes: `é` as C3 A9 and as 65 CC 81 are different records.
    public static func == (lhs: DNSOverride, rhs: DNSOverride) -> Bool {
        lhs.id == rhs.id && lhs.enabled == rhs.enabled
            && lhs.domain.utf8.elementsEqual(rhs.domain.utf8)
            && lhs.value.utf8.elementsEqual(rhs.value.utf8)
            && lhs.qtype.utf8.elementsEqual(rhs.qtype.utf8)
    }

    public static func valuePlaceholder(for qtype: String) -> String {
        switch qtype {
        case "A": return "192.0.2.1"
        case "AAAA": return "2001:db8::1"
        case "CNAME": return "target.example.com"
        case "MX": return "mail.example.com"
        case "TXT": return "v=spf1 include:example.com ~all"
        case "PTR": return "host.example.com"
        case "NS": return "ns1.example.com"
        default: return "value"
        }
    }
}

// MARK: - Blocklist Models

public enum BlocklistCategory: String, Codable, CaseIterable, Equatable, Sendable {
    case adsTracking = "ads_tracking"
    case malwareSecurity = "malware_security"
    case adultContent = "adult"
    case gambling = "gambling"
    case socialMedia = "social"
    case miscellaneous = "misc"

    /// The persisted `identifier`, and the tag lookup history records.
    public var identifier: String { rawValue }

    /// The category's name, from the catalog.
    public var name: String {
        PolicyMetadata.current.blocklistCatalog.entry(for: self).name
    }

    public var description: String {
        switch self {
        case .adsTracking:
            return "Blocks ads, trackers, and apps reporting how you use them"
        case .malwareSecurity:
            return "Blocks malware, scams, and security threats"
        case .adultContent:
            return "Blocks adult and pornographic sites"
        case .gambling:
            return "Blocks gambling sites"
        case .socialMedia:
            return "Blocks Facebook, Instagram, TikTok, X, Snapchat"
        case .miscellaneous:
            return "Blocks pop-ups, link shorteners, and services apps use to skip MacDNS"
        }
    }
}

/// The levels a category can offer. Which ones it does, and the list each
/// selects, come from the catalog (`PolicyMetadata.blocklistCatalog`).
public enum CategoryLevel: String, CaseIterable, Equatable, Sendable {
    case disabled
    case light
    case normal
    case pro
    case proPlus = "pro_plus"
    case ultimate

    public var label: String {
        switch self {
        case .disabled: return "Disabled"
        case .light: return "Light"
        case .normal: return "Normal"
        case .pro: return "Pro"
        case .proPlus: return "Pro+"
        case .ultimate: return "Ultimate"
        }
    }

    public static func availableLevels(for category: BlocklistCategory) -> [CategoryLevel] {
        PolicyMetadata.current.blocklistCatalog.levels(for: category)
    }
}

// Matches the Rust `CategoryConfig` format.
public struct CategoryConfig: Codable, Equatable, Sendable {
    public var name: String
    public var identifier: String
    public var level: String
    public var action: String
    public var enabled: Bool

    public init(name: String, identifier: String, level: String, action: String = "null", enabled: Bool = true) {
        self.name = name
        self.identifier = identifier
        self.level = level
        self.action = action
        self.enabled = enabled
    }

    /// The entry that selects `level`.
    public init(_ level: BlocklistCatalog.Level) {
        self.init(name: level.entryName, identifier: level.category.identifier, level: level.listId)
    }
}

// Matches the Rust `BlocklistConfig` format.
public struct BlocklistSettings: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var categories: [CategoryConfig]
    public var dbBasePath: String
    public var lastUpdated: Date?

    private enum CodingKeys: String, CodingKey {
        case enabled
        case categories
        case dbBasePath = "db_base_path"
        case lastUpdated = "last_updated"
    }

    public init(
        enabled: Bool = true,
        categories: [CategoryConfig]? = nil,
        dbBasePath: String = PathResolver.blocklistsDir.path,
        lastUpdated: Date? = nil
    ) {
        self.enabled = enabled
        self.dbBasePath = dbBasePath
        self.lastUpdated = lastUpdated

        if let categories = categories {
            self.categories = categories
        } else {
            let catalog = PolicyMetadata.current.blocklistCatalog
            self.categories = catalog.categories.compactMap { entry in
                catalog.level(entry.defaultLevel, of: entry.category).map(CategoryConfig.init)
            }
        }
    }

    public func level(for category: BlocklistCategory) -> CategoryLevel {
        guard let config = categories.first(where: { $0.identifier == category.identifier }) else {
            return .disabled
        }
        return PolicyMetadata.current.blocklistCatalog.level(listId: config.level, of: category)
    }

    /// A level the catalog does not offer for `category` leaves it off.
    public mutating func setLevel(_ level: CategoryLevel, for category: BlocklistCategory) {
        categories.removeAll(where: { $0.identifier == category.identifier })
        if let entry = PolicyMetadata.current.blocklistCatalog.level(level, of: category) {
            categories.append(CategoryConfig(entry))
        }
    }
}

// MARK: - Blocklist Settings Persistence

/// Blocklist settings are user configuration, so they are persisted in
/// `state.json` under `blocklist` and travel through the same revision-guarded,
/// flock-serialized transaction as every other field. The Rust scheduler reads
/// the same fragment.
public enum BlocklistSettingsTransactionPolicy {
    public static let stateKey = "blocklist"

    public enum PersistedSettings: Equatable {
        case missing
        case valid(BlocklistSettings)
        case malformed
    }

    /// The `state.json` fragment for a settings value. `db_base_path` is a
    /// machine path each reader derives, so it is not persisted as user
    /// configuration.
    public static func fragment(for settings: BlocklistSettings) -> [String: Any] {
        var fragment: [String: Any] = [
            "enabled": settings.enabled,
            "categories": settings.categories.map { category in
                [
                    "name": category.name,
                    "identifier": category.identifier,
                    "level": category.level,
                    "action": category.action,
                    "enabled": category.enabled,
                ] as [String: Any]
            },
        ]
        if let lastUpdated = settings.lastUpdated {
            fragment["last_updated"] = lastUpdated.timeIntervalSinceReferenceDate
        }
        return fragment
    }

    public static func config(
        _ config: [String: Any],
        settings: BlocklistSettings
    ) -> [String: Any] {
        var updated = config
        updated[stateKey] = fragment(for: settings)
        return updated
    }
}

// MARK: - Blocklist Statistics Model

public enum BlockedCategory: Codable, Equatable, Hashable, Sendable {
    case blocklist(BlocklistCategory)
    case rebinding

    public static var allCases: [BlockedCategory] {
        BlocklistCategory.allCases.map(BlockedCategory.blocklist) + [.rebinding]
    }

    public var identifier: String {
        switch self {
        case .blocklist(let category): return category.identifier
        case .rebinding: return "rebinding"
        }
    }

    public var name: String {
        switch self {
        case .blocklist(let category): return category.name
        case .rebinding: return "Rebinding Protection"
        }
    }
}

public struct BlockedDomain: Codable, Equatable, Identifiable {
    public let id: UUID
    public var domain: String
    /// The rule that matched (parent domain for blocklist, or blocked IP and range for rebinding).
    public var matchedRule: String
    public var category: BlockedCategory
    public var blockCount: Int

    public var rowKey: String { "\(domain)|\(category.identifier)" }

    public init(
        id: UUID = UUID(),
        domain: String,
        matchedRule: String? = nil,
        category: BlockedCategory,
        blockCount: Int = 1
    ) {
        self.id = id
        self.domain = domain
        self.matchedRule = matchedRule ?? domain
        self.category = category
        self.blockCount = blockCount
    }

    public init(
        id: UUID = UUID(),
        domain: String,
        matchedRule: String? = nil,
        category: BlocklistCategory,
        blockCount: Int = 1
    ) {
        self.init(
            id: id,
            domain: domain,
            matchedRule: matchedRule,
            category: .blocklist(category),
            blockCount: blockCount
        )
    }
}

// MARK: - Allowlist Model
public struct AllowedDomain: Codable, Equatable, Identifiable, Hashable, Sendable {
    public let id: UUID
    public var domain: String
    public var enabled: Bool

    public init(id: UUID = UUID(), domain: String, enabled: Bool = true) {
        self.id = id
        self.domain = domain
        self.enabled = enabled
    }
}

// MARK: - JSON Coding Helpers

public enum JSONCoding {
    /// Dates use the default strategy, seconds since the reference date.
    public static var encoder: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .prettyPrinted
        return encoder
    }

    public static var decoder: JSONDecoder {
        return JSONDecoder()
    }
}

// MARK: - Dictionary Parsing Extensions

extension ForwardZone {
    public func toDictionary() -> [String: Any] {
        return [
            "id": id.uuidString,
            "domain": domain,
            "forwardIP": forwardIP,
            "enabled": enabled,
        ]
    }
}

extension DNSOverride {
    public func toDictionary() -> [String: Any] {
        return [
            "id": id.uuidString,
            "domain": domain,
            "value": value,
            "qtype": qtype,
            "enabled": enabled,
        ]
    }
}

extension AllowedDomain {
    /// Parses the XPC/`state.json` dictionary form. Nil when a required field
    /// is missing. A missing or malformed `id` gets a fresh UUID.
    public init?(from dict: [String: Any]) {
        guard let domain = dict["domain"] as? String else { return nil }

        let id = (dict["id"] as? String).flatMap { UUID(uuidString: $0) } ?? UUID()
        let enabled = dict["enabled"] as? Bool ?? true

        self.init(id: id, domain: domain, enabled: enabled)
    }

    public func toDictionary() -> [String: Any] {
        return [
            "id": id.uuidString,
            "domain": domain,
            "enabled": enabled,
        ]
    }

    public static func parseArray(_ dicts: [[String: Any]]) -> [AllowedDomain] {
        return dicts.compactMap { AllowedDomain(from: $0) }
    }
}
