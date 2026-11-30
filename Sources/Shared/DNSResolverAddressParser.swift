// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

/// Facade over the address ops of `dns_config_validate_json`
/// (`macdns_config::address`), the one forward-target address gate shared by
/// the network parser, the App's IP validation, the policy save path and the
/// resolver's `zones::validate_forward_target`.
///
/// Addresses parse strictly, as Rust `IpAddr::from_str` does: IPv4 is four
/// decimal octets without leading zeros, IPv6 carries no `%scope`, and text
/// holding NUL is not an address.
///
/// When the configuration core cannot answer (`ConfigOp` logs why), every
/// query fails closed: no text is an address, nothing is a usable forward
/// target and no resolver is listed, so the agent stays in bypass instead of
/// forwarding to a server no check accepted.
public enum DNSResolverAddressParser {
    /// Resolvers the network hands us, filtered down to addresses that can
    /// actually answer a query: the usable `ServerAddresses` of `globalDNS` in
    /// order, then the DHCP Option 6 addresses not already listed. A hotspot
    /// advertising `0.0.0.0` or a multicast group as its DNS server would
    /// otherwise be configured as a captive forwarding target and black-hole
    /// every query until the forward timeout. With none left the agent falls
    /// back to bypass, which keeps portal sign-in working over the system
    /// resolver.
    public static func serverAddresses(globalDNS: [String: Any]?, dhcpOption6: Data?) -> [String] {
        let globalServers = globalDNS?["ServerAddresses"] as? [String]
        return servers([
            "op": "address_merge_servers",
            "global_servers": globalServers.map { $0 as Any } ?? NSNull(),
            "option6_b64": dhcpOption6.map { $0.base64EncodedString() as Any } ?? NSNull(),
        ])
    }

    /// IPv4 resolvers in a DHCP Option 6 payload: consecutive four-byte
    /// addresses, a trailing partial address dropped, unusable addresses
    /// skipped, duplicates removed keeping the first occurrence.
    public static func ipv4Addresses(fromDHCPOption6 option6: Data) -> [String] {
        servers(["op": "address_parse_dhcp_option6", "option6_b64": option6.base64EncodedString()])
    }

    public static func isUsableForwardTarget(_ value: String) -> Bool {
        inspect(value)?.usableForwardTarget ?? false
    }

    public static func isIPAddress(_ value: String) -> Bool {
        inspect(value)?.isIPAddress ?? false
    }

    /// Why the address can never answer a DNS query (`unspecified`,
    /// `broadcast` or `multicast`), or nil when it can or when `value` is not
    /// an address. Loopback and host-owned addresses stay usable because a
    /// local resolver may legitimately listen on port 53.
    public static func unusableForwardTargetKind(_ value: String) -> String? {
        inspect(value)?.unusableKind
    }

    private struct Inspection {
        let isIPAddress: Bool
        let unusableKind: String?
        let usableForwardTarget: Bool
    }

    private static func inspect(_ value: String) -> Inspection? {
        let op = "address_inspect"
        let result = ConfigOp.run(["op": op, "value": value]).flatMap { data in
            Result {
                Inspection(
                    isIPAddress: try ConfigOp.boolean(data, "is_ip_address", op: op).get(),
                    unusableKind: try ConfigOp.nullableString(data, "unusable_kind", op: op).get(),
                    usableForwardTarget: try ConfigOp.boolean(data, "usable_forward_target", op: op).get()
                )
            }
            .mapError { $0 as? ConfigOpError ?? .malformedExchange(op: op) }
        }
        return try? result.get()
    }

    private static func servers(_ meta: [String: Any]) -> [String] {
        let op = meta["op"] as? String ?? "?"
        return (try? ConfigOp.run(meta).flatMap { ConfigOp.strings($0, "servers", op: op) }.get()) ?? []
    }
}
