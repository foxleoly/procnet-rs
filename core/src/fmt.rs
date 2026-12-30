//! 格式化与私网过滤。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 字节数：<1000 显示整数 B，否则一位小数 + 单位
pub fn fmt_bytes(v: u64) -> String {
    const U: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    if v < 1000 {
        return format!("{v}B");
    }
    let mut d = v as f64;
    let mut i = 0usize;
    while d >= 1000.0 && i < 5 {
        d /= 1000.0;
        i += 1;
    }
    format!("{d:.1}{}", U[i])
}

/// comm：16 字节 NUL 填充 → 字符串
pub fn comm_of(bytes: &[u8; 16]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// 目的地址解析。None = 未连接（全零）。IPv4-mapped 按 IPv4 显示。
pub fn dst_ip(family: u32, daddr: &[u8; 16]) -> Option<String> {
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 10;
    if family == AF_INET {
        let v4 = [daddr[0], daddr[1], daddr[2], daddr[3]];
        if v4 == [0; 4] {
            return None;
        }
        Some(Ipv4Addr::from(v4).to_string())
    } else if family == AF_INET6 {
        if daddr.iter().all(|&b| b == 0) {
            return None;
        }
        let v6 = Ipv6Addr::from(*daddr);
        if let Some(v4) = v6.to_ipv4_mapped() {
            return Some(v4.to_string());
        }
        Some(v6.to_string())
    } else {
        None
    }
}

/// Stored Linux peers use an unbracketed IPv6 address; macOS peers use brackets.
pub(crate) fn peer_address(peer: &str) -> Option<(IpAddr, u16)> {
    let (host, port) = peer.rsplit_once(':')?;
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let ip = if let Some((address, _zone)) = host.split_once('%') {
        IpAddr::V6(address.parse().ok()?)
    } else {
        host.parse::<IpAddr>().ok()?
    };
    let ip = match ip {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
        ip => ip,
    };
    Some((ip, port.parse().ok()?))
}

/// 私网/保留地址及 IANA 登记为不可全局到达的地址判断。
pub fn is_private(ip: &str) -> bool {
    if let Ok(v4) = ip.parse::<Ipv4Addr>() {
        return priv_v4(v4.octets());
    }
    if let Ok(v6) = ip.parse::<Ipv6Addr>() {
        if let Some(v4) = v6.to_ipv4_mapped() {
            return priv_v4(v4.octets());
        }
        return priv_v6(v6.octets());
    }
    true // 解析不了的一律不外发
}

fn priv_v4(a: [u8; 4]) -> bool {
    matches!(
        a,
        [0, ..] | [10, ..] | [127, ..] | [169, 254, ..] | [192, 168, ..]
    ) || (a[0] == 172 && (16..=31).contains(&a[1]))
        || (a[0] == 100 && (64..=127).contains(&a[1]))
        || (a[0] == 198 && (18..=19).contains(&a[1]))
        || (a[0] == 192 && a[1] == 0 && a[2] == 2)
        || (a[0] == 198 && a[1] == 51 && a[2] == 100)
        || (a[0] == 203 && a[1] == 0 && a[2] == 113)
        || a[0] >= 224
}

fn priv_v6(a: [u8; 16]) -> bool {
    // IANA IPv6 registry: 2001::/23 is non-global except its specific public allocations below.
    let ietf_assignment = a[0] == 0x20 && a[1] == 0x01 && a[2] <= 1;
    let globally_reachable_ietf = ietf_assignment
        && ((a[2] == 0
            && a[3] == 1
            && a[4..15].iter().all(|&byte| byte == 0)
            && (1..=3).contains(&a[15]))
            || (a[2] == 0 && a[3] == 3)
            || (a[2] == 0 && a[3] == 4 && a[4] == 1 && a[5] == 0x12)
            || (a[2] == 0 && (0x20..=0x2f).contains(&a[3]))
            || (a[2] == 0 && (0x30..=0x3f).contains(&a[3])));
    a.iter().all(|&b| b == 0)
        || (a[..15].iter().all(|&b| b == 0) && a[15] == 1)
        || (a[0] & 0xfe) == 0xfc
        || (a[0] == 0xfe && (a[1] & 0xc0) == 0x80)
        || (a[0] == 0x20 && a[1] == 0x01 && a[2] == 0x0d && a[3] == 0xb8)
        // Locally used translation, discard-only, and dummy IPv6 prefixes.
        || (a[0] == 0 && a[1] == 0x64 && a[2] == 0xff && a[3] == 0x9b && a[4] == 0 && a[5] == 1)
        || (a[0] == 1 && a[1] == 0 && a[2..8].iter().all(|&byte| byte == 0))
        || (a[0] == 1 && a[1] == 0 && a[2..7].iter().all(|&byte| byte == 0) && a[7] == 1)
        || (ietf_assignment && !globally_reachable_ietf)
        // Benchmarking (2001:2::/48), 3fff::/20 documentation, and 5f00::/16 SRv6 SIDs.
        || (a[0] == 0x3f && a[1] == 0xff && (a[2] & 0xf0) == 0)
        || (a[0] == 0x5f && a[1] == 0)
        || a[0] == 0xff
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_format() {
        assert_eq!(fmt_bytes(0), "0B");
        assert_eq!(fmt_bytes(999), "999B");
        assert_eq!(fmt_bytes(1500), "1.5KB");
        assert_eq!(fmt_bytes(6_291_456), "6.3MB");
    }

    #[test]
    fn mapped_addresses_preserve_classification_and_rendering() {
        for first in 0..=255 {
            for second in [0, 16, 18, 31, 32, 63, 64, 127, 128, 168, 254, 255] {
                let bytes = [first, second, 1, 7];
                let v4 = Ipv4Addr::from(bytes);
                let v6 = v4.to_ipv6_mapped();
                let plain = v4.to_string();
                assert_eq!(is_private(&v6.to_string()), is_private(&plain));
                assert_eq!(dst_ip(10, &v6.octets()), Some(plain));
            }
        }
    }

    #[test]
    fn ipv4_reserved_prefix_edges_match_the_complete_byte_ranges() {
        for second in 0..=255 {
            assert_eq!(
                is_private(&format!("172.{second}.0.1")),
                (16..=31).contains(&second)
            );
            assert_eq!(
                is_private(&format!("100.{second}.0.1")),
                (64..=127).contains(&second)
            );
            assert_eq!(is_private(&format!("169.{second}.0.1")), second == 254);
            assert_eq!(
                is_private(&format!("198.{second}.0.1")),
                (18..=19).contains(&second)
            );
        }
        for first in 0..=255 {
            let expected = matches!(first, 0 | 10 | 127 | 224..=255);
            assert_eq!(is_private(&format!("{first}.0.0.1")), expected);
        }
        for (address, expected) in [
            ("192.0.1.1", false),
            ("192.0.2.1", true),
            ("192.167.1.1", false),
            ("192.168.1.1", true),
            ("192.169.1.1", false),
            ("198.17.100.1", false),
            ("198.18.100.1", true),
            ("198.19.100.1", true),
            ("198.20.100.1", false),
            ("198.50.100.1", false),
            ("198.51.100.1", true),
            ("198.52.100.1", false),
            ("203.0.112.1", false),
            ("203.0.113.1", true),
            ("203.0.114.1", false),
        ] {
            assert_eq!(is_private(address), expected, "{address}");
        }
    }

    #[test]
    fn ipv6_reserved_prefix_edges_filter_documentation_and_special_ranges() {
        for (address, expected) in [
            ("fbff::1", false),
            ("fc00::1", true),
            ("fdff::1", true),
            ("fe00::1", false),
            ("fe7f::1", false),
            ("fe80::1", true),
            ("febf::1", true),
            ("fec0::1", false),
            ("2001:db7::1", false),
            ("2001:db8::1", true),
            ("2001:db9::1", false),
            ("feff::1", false),
            ("ff00::1", true),
        ] {
            assert_eq!(is_private(address), expected, "{address}");
        }
    }

    #[test]
    fn ipv6_iana_non_global_special_ranges_filter_boundaries_without_blocking_global_allocations() {
        for (address, expected) in [
            ("64:ff9b:1::", true),
            ("64:ff9b:1:ffff:ffff:ffff:ffff:ffff", true),
            ("64:ff9b:2::", false),
            ("100::", true),
            ("100:0:0:0:ffff:ffff:ffff:ffff", true),
            ("100:0:0:1::", true),
            ("100:0:0:1:ffff:ffff:ffff:ffff", true),
            ("100:0:0:2::", false),
            ("2001::", true),
            ("2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", true),
            ("2001:200::", false),
            ("2001:1::1", false),
            ("2001:1::2", false),
            ("2001:1::3", false),
            ("2001:1::4", true),
            ("2001:2::", true),
            ("2001:2:0:ffff:ffff:ffff:ffff:ffff", true),
            ("2001:2:1::", true),
            ("2001:3::1", false),
            ("2001:3:ffff:ffff:ffff:ffff:ffff:ffff", false),
            ("2001:4::", true),
            ("2001:4:112::1", false),
            ("2001:4:112:ffff:ffff:ffff:ffff:ffff", false),
            ("2001:4:113::", true),
            ("2001:20::1", false),
            ("2001:2f:ffff:ffff:ffff:ffff:ffff:ffff", false),
            ("2001:30::1", false),
            ("2001:3f:ffff:ffff:ffff:ffff:ffff:ffff", false),
            ("2001:40::", true),
            ("3fff::", true),
            ("3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", true),
            ("3fff:1000::", false),
            ("5f00::", true),
            ("5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
            ("5f01::", false),
            ("64:ff9b::1", false),
            ("2620:4f:8000::1", false),
        ] {
            assert_eq!(is_private(address), expected, "{address}");
        }
    }

    #[test]
    fn peer_format_variants_normalize_to_the_same_ip_and_port() {
        for first in 0..=255 {
            for second in [0, 1, 16, 31, 63, 64, 127, 128, 169, 192, 254, 255] {
                let expected = Ipv4Addr::new(first, second, 5, 8);
                let mapped = expected.to_ipv6_mapped();
                for peer in [
                    format!("{expected}:443"),
                    format!("{mapped}:443"),
                    format!("[{mapped}]:443"),
                    format!("{mapped}%3:443"),
                ] {
                    assert_eq!(
                        peer_address(&peer),
                        Some((IpAddr::V4(expected), 443)),
                        "{peer}"
                    );
                }
                let v6 = Ipv6Addr::new(u16::from(first), u16::from(second), 0x2001, 0, 0, 0, 5, 8);
                for peer in [
                    format!("{v6}:8443"),
                    format!("[{v6}]:8443"),
                    format!("{v6}%3:8443"),
                ] {
                    assert_eq!(peer_address(&peer), Some((IpAddr::V6(v6), 8443)), "{peer}");
                }
            }
        }
        for invalid in [
            "",
            "example.com:443",
            "1.1.1.1:not-a-port",
            "[::1]443",
            "1.1.1.1:65536",
        ] {
            assert_eq!(peer_address(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn private_checks() {
        for s in [
            "192.168.1.1",
            "10.0.0.1",
            "172.16.5.5",
            "100.64.1.1",
            "198.18.0.35",
            "fd00::1",
            "fe80::1",
            "2001:db8::1",
            "127.0.0.1",
        ] {
            assert!(is_private(s), "{s} 应为私网");
        }
        for s in [
            "1.1.1.1",
            "8.8.8.8",
            "172.32.0.1",
            "240e::1",
            "104.20.23.154",
        ] {
            assert!(!is_private(s), "{s} 应为公网");
        }
    }
}
