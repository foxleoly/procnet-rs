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
    let host = host.strip_prefix('[').and_then(|host| host.strip_suffix(']')).unwrap_or(host);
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

/// 私网/保留地址判断（含 ::1）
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
    matches!(a,
        [0, ..] | [10, ..] | [127, ..] | [169, 254, ..] | [192, 168, ..]
    ) || (a[0] == 172 && (16..=31).contains(&a[1]))
        || (a[0] == 100 && (64..=127).contains(&a[1]))
        || (a[0] == 198 && a[1] == 18)
        || (a[0] == 192 && a[1] == 0 && a[2] == 2)
        || (a[0] == 198 && a[1] == 51 && a[2] == 100)
        || (a[0] == 203 && a[1] == 0 && a[2] == 113)
        || a[0] >= 224
}

fn priv_v6(a: [u8; 16]) -> bool {
    a.iter().all(|&b| b == 0)
        || (a[..15].iter().all(|&b| b == 0) && a[15] == 1)
        || (a[0] & 0xfe) == 0xfc
        || (a[0] == 0xfe && (a[1] & 0xc0) == 0x80)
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
    fn private_checks() {
        for s in ["192.168.1.1", "10.0.0.1", "172.16.5.5", "100.64.1.1", "198.18.0.35", "fd00::1", "fe80::1", "127.0.0.1"] {
            assert!(is_private(s), "{s} 应为私网");
        }
        for s in ["1.1.1.1", "8.8.8.8", "172.32.0.1", "240e::1", "104.20.23.154"] {
            assert!(!is_private(s), "{s} 应为公网");
        }
    }
}
