// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

use super::*;

fn kind(value: &str) -> Option<&'static str> {
    parse_ip_address(value)
        .and_then(unusable_kind)
        .map(UnusableTargetKind::as_str)
}

/// The F1B-02 contract: four strict IPv4 octets, IPv6 without `%scope`, and
/// nothing after the address, NUL included. Darwin's `inet_pton` accepted the
/// leading-zero, scoped and NUL-cut forms the App used to admit.
#[test]
fn addresses_parse_strictly() {
    for valid in [
        "0.0.0.0",
        "10.0.0.1",
        "192.168.1.1",
        "255.255.255.255",
        "::",
        "::1",
        "fe80::1",
        "FE80::A",
        "2001:db8::53",
        "ff02::fb",
        "::ffff:192.0.2.1",
        "::1.2.3.4",
        "1:2:3:4:5:6:1.2.3.4",
        "a:b:c:d:e:f:1.2.3.4",
        "2001:0db8:0000:0000:0000:0000:0000:0053",
        "1:2:3:4:5:6:7:8",
        "1:2:3:4:5:6:7::",
        "::1:2:3:4:5:6:7",
    ] {
        assert!(parse_ip_address(valid).is_some(), "{valid:?}");
    }
    for invalid in [
        "",
        "120.0.2",
        "1.2.3",
        "1.2.3.4.5",
        "1.2.3.4.",
        ".1.2.3.4",
        "1..2.3",
        "1.2.3.256",
        "256.1.1.1",
        "1.2.3.-1",
        "+1.2.3.4",
        "0x1.2.3.4",
        "0x7f.0.0.1",
        "1.2.3.4 ",
        " 1.2.3.4",
        "1.2.3.4/24",
        "1.2.3.4:53",
        "1.2.3.4%en0",
        "\u{0661}.\u{0662}.\u{0663}.\u{0664}",
        "localhost",
        "not-an-ip",
        "[::1]",
        ":::",
        "1:::",
        ":1::",
        "::1:",
        "1::2:",
        "1:2:3:4:5:6:7:8:",
        "1:2:3:4:5:6:7:8::",
        "1:2:3:4:5:6:7:8:9",
        "1:2:3:4:5:6:7:1.2.3.4",
        "::1.2.3",
        "::1.2.3.4:1",
        "::ffff:1.2.3.4.5",
        "::ffff:256.1.1.1",
        "2001:db8:::53",
        "2001:db8::53::1",
        "12345::",
        "g::1",
    ] {
        assert!(!parse_ip_address(invalid).is_some(), "{invalid:?}");
    }
}

#[test]
fn leading_zero_octets_are_rejected() {
    for value in [
        "01.2.3.4",
        "010.0.0.1",
        "001.2.3.4",
        "1.02.3.4",
        "1.2.3.04",
        "00.0.0.0",
        "0.0.0.00",
        "010.000.000.001",
        "0000000001.2.3.4",
        "::ffff:01.2.3.4",
        "::ffff:001.2.3.4",
        "::1.2.3.04",
    ] {
        assert!(!parse_ip_address(value).is_some(), "{value:?}");
        assert_eq!(kind(value), None, "{value:?}");
        assert!(!is_usable_forward_target(value), "{value:?}");
    }
}

#[test]
fn ipv6_scopes_are_rejected() {
    for value in [
        "fe80::1%en0",
        "fe80::1%1",
        "fe80::1%",
        "fe80::1%a b",
        "fe80::1%en0 ",
        "fe80::1%:",
        "fe80::1%%",
        "::%en0",
        "::1%lo0",
        "ff02::fb%en0",
        "::ffff:1.2.3.4%en0",
    ] {
        assert!(!parse_ip_address(value).is_some(), "{value:?}");
        assert_eq!(kind(value), None, "{value:?}");
        assert!(!is_usable_forward_target(value), "{value:?}");
    }
}

#[test]
fn an_embedded_nul_is_rejected() {
    for value in [
        "1.1.1.1\0",
        "1.1.1.1\0x",
        "\u{0}1.1.1.1",
        "1.1\0.1.1",
        "::1\0",
        "::1\0%%",
        "0.0.0.0\0",
    ] {
        assert!(!parse_ip_address(value).is_some(), "{value:?}");
        assert_eq!(kind(value), None, "{value:?}");
        assert!(!is_usable_forward_target(value), "{value:?}");
    }
}

#[test]
fn parsed_addresses_keep_their_octets() {
    assert_eq!(
        parse_ip_address("10.0.0.1"),
        Some("10.0.0.1".parse().unwrap())
    );
    assert_eq!(
        parse_ip_address("1::1.2.3.4"),
        Some("1::102:304".parse().unwrap())
    );
    assert_eq!(
        parse_ip_address("1:2::7:8"),
        Some("1:2::7:8".parse().unwrap())
    );
    assert_eq!(parse_ip_address("::"), Some("::".parse().unwrap()));
}

#[test]
fn unusable_kinds_use_the_exact_words() {
    assert_eq!(kind("0.0.0.0"), Some("unspecified"));
    assert_eq!(kind("255.255.255.255"), Some("broadcast"));
    assert_eq!(kind("224.0.0.0"), Some("multicast"));
    assert_eq!(kind("224.0.0.251"), Some("multicast"));
    assert_eq!(kind("239.255.255.250"), Some("multicast"));
    assert_eq!(kind("239.255.255.255"), Some("multicast"));
    assert_eq!(kind("::"), Some("unspecified"));
    assert_eq!(kind("0:0:0:0:0:0:0:0"), Some("unspecified"));
    assert_eq!(kind("ff02::fb"), Some("multicast"));
    assert_eq!(kind("ff00::"), Some("multicast"));
    assert_eq!(UnusableTargetKind::Broadcast.to_string(), "broadcast");
}

#[test]
fn usable_and_malformed_addresses_have_no_kind() {
    for usable in [
        "127.0.0.1",
        "::1",
        "10.0.0.1",
        "192.168.1.1",
        "2001:db8::53",
        "223.255.255.255",
        "240.0.0.1",
        "255.255.255.254",
        "0.0.0.1",
        "::ffff:0.0.0.0",
        "::ffff:224.0.0.1",
        "2001:DB8::53",
        "1:2:3:4:5:6:7:8",
        "fe80::1",
    ] {
        assert_eq!(kind(usable), None, "{usable}");
        assert!(is_usable_forward_target(usable), "{usable}");
    }
    for malformed in ["", "not-an-ip", "120.0.2", "fe80::1%%", "fe80::1%en0"] {
        assert_eq!(kind(malformed), None, "{malformed:?}");
        assert!(!is_usable_forward_target(malformed), "{malformed:?}");
    }
    for unusable in [
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.251",
        "::",
        "ff02::fb",
    ] {
        assert!(!is_usable_forward_target(unusable), "{unusable}");
    }
}

#[test]
fn dhcp_option6_reads_four_byte_addresses_in_order() {
    assert_eq!(
        ipv4_addresses_from_dhcp_option6(&[192, 168, 1, 1, 8, 8, 8, 8]),
        vec!["192.168.1.1", "8.8.8.8"]
    );
    assert!(ipv4_addresses_from_dhcp_option6(&[]).is_empty());
}

#[test]
fn dhcp_option6_drops_a_trailing_partial_address() {
    for tail in 1..4 {
        let mut bytes = vec![10, 0, 0, 1];
        bytes.extend(std::iter::repeat_n(9u8, tail));
        assert_eq!(ipv4_addresses_from_dhcp_option6(&bytes), vec!["10.0.0.1"]);
    }
    assert!(ipv4_addresses_from_dhcp_option6(&[1, 2, 3]).is_empty());
}

#[test]
fn dhcp_option6_skips_unusable_and_repeated_addresses() {
    let bytes = [
        0, 0, 0, 0, // unspecified
        10, 0, 0, 1, //
        255, 255, 255, 255, // broadcast
        224, 0, 0, 251, // multicast
        10, 0, 0, 1, // repeat
        1, 1, 1, 1, //
    ];
    assert_eq!(
        ipv4_addresses_from_dhcp_option6(&bytes),
        vec!["10.0.0.1", "1.1.1.1"]
    );
}

#[test]
fn server_addresses_lists_global_dns_then_option6() {
    let global = vec![
        "192.168.1.1".to_string(),
        "0.0.0.0".to_string(),
        "fe80::1%%".to_string(),
        "2001:db8::53".to_string(),
        "192.168.1.1".to_string(),
        "not-an-ip".to_string(),
    ];
    let option6 = [8, 8, 8, 8, 192, 168, 1, 1, 9, 9, 9];
    assert_eq!(
        server_addresses(Some(&global), Some(&option6)),
        vec!["192.168.1.1", "2001:db8::53", "8.8.8.8"]
    );
    assert_eq!(
        server_addresses(None, Some(&option6)),
        vec!["8.8.8.8", "192.168.1.1"]
    );
    assert_eq!(
        server_addresses(Some(&global), None),
        vec!["192.168.1.1", "2001:db8::53"]
    );
    assert!(server_addresses(None, None).is_empty());
    assert!(server_addresses(Some(&[]), Some(&[])).is_empty());
}

/// configd scopes a link-local resolver as `fe80::1%en0`. The forwarder takes
/// plain addresses and has no interface for the scope, so the scoped server is
/// left out and every other server still makes the list.
#[test]
fn server_addresses_skip_a_scoped_system_resolver() {
    let global = vec![
        "fe80::1%en0".to_string(),
        "192.168.1.1".to_string(),
        "fe80::2%en0".to_string(),
        "fd00::53".to_string(),
    ];
    let servers = server_addresses(Some(&global), Some(&[10, 0, 0, 1]));
    assert_eq!(servers, vec!["192.168.1.1", "fd00::53", "10.0.0.1"]);
    assert!(servers
        .iter()
        .all(|server| server.parse::<IpAddr>().is_ok()));

    let only_scoped = vec!["fe80::1%en0".to_string()];
    assert!(server_addresses(Some(&only_scoped), None).is_empty());
}

#[test]
fn server_addresses_keep_global_text_as_given() {
    let global = vec!["2001:DB8::53".to_string(), "2001:db8::53".to_string()];
    assert_eq!(
        server_addresses(Some(&global), None),
        vec!["2001:DB8::53", "2001:db8::53"],
        "duplicates are compared as text, like the App"
    );
}
