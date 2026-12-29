use std::{collections::HashMap, net::IpAddr, time::{Duration, Instant}};

use anyhow::{Context, Result, ensure};
use aya::{Ebpf, maps::{Array, MapData, RingBuf}, programs::{CgroupSkb, CgroupSkbAttachType, links::CgroupAttachMode}};
use procnet_types::{HANDSHAKE_LIMIT, HandshakeChunk, PeerKey, PeerVal};

pub struct Destination {
    pub host: String,
    pub source: &'static str,
}

pub struct Handshakes {
    ring: RingBuf<MapData>,
    pending: HashMap<u64, (Instant, Vec<u8>)>,
    destinations: HashMap<u64, Destination>,
}

impl Handshakes {
    pub fn attach(bpf: &mut Ebpf) -> Option<Self> {
        match Self::start(bpf) {
            Ok(capture) => Some(capture),
            Err(error) => {
                eprintln!("[procnet] 无法启用域名采集: {error:#}");
                None
            }
        }
    }

    fn start(bpf: &mut Ebpf) -> Result<Self> {
        let offset = cookie_offset()?;
        let ring = RingBuf::try_from(bpf.take_map("HANDSHAKES").context("缺少 HANDSHAKES map")?)?;
        let cgroup = std::fs::File::open("/sys/fs/cgroup").context("无法打开 cgroup v2 根目录")?;
        let program: &mut CgroupSkb = bpf.program_mut("capture_handshake").context("缺少域名采集程序")?.try_into()?;
        program.load()?;
        // BPF_LINK_CREATE uses zero flags for cgroup links. The kernel manages coexistence.
        program.attach(cgroup, CgroupSkbAttachType::Egress, CgroupAttachMode::Single)?;
        let mut config = Array::<_, u32>::try_from(bpf.map_mut("SOCKET_COOKIE_OFFSET").context("缺少 SOCKET_COOKIE_OFFSET map")?)?;
        config.set(0, &offset, 0)?;
        Ok(Self { ring, pending: HashMap::new(), destinations: HashMap::new() })
    }

    pub fn collect(&mut self, peers: &[(PeerKey, PeerVal)]) {
        let now = Instant::now();
        self.pending.retain(|_, (started, _)| now.duration_since(*started) < Duration::from_secs(30));
        if !self.destinations.is_empty() {
            let active: std::collections::HashSet<_> = peers.iter().map(|(key, _)| key.socket_cookie).collect();
            self.destinations.retain(|cookie, _| active.contains(cookie));
        }
        while let Some(record) = self.ring.next() {
            let Some((header, payload)) = record.split_at_checked(size_of::<HandshakeChunk>()) else {
                continue;
            };
            // The shared header contains only initialized integers, with layout fixed by repr(C).
            let header = unsafe { header.as_ptr().cast::<HandshakeChunk>().read_unaligned() };
            let cookie = header.socket_cookie;
            let offset = header.offset as usize;
            if header.len as usize != payload.len() || offset + payload.len() > HANDSHAKE_LIMIT || self.destinations.contains_key(&cookie) {
                continue;
            }
            let mut prefix = if offset == 0 {
                Vec::new()
            } else if let Some((_, prefix)) = self.pending.remove(&cookie).filter(|(_, prefix)| prefix.len() == offset) {
                prefix
            } else {
                continue;
            };
            let bytes = if offset == 0 {
                payload
            } else {
                prefix.extend_from_slice(payload);
                &prefix
            };
            match inspect(bytes) {
                Probe::Found(destination) if self.destinations.len() < 8192 => {
                    self.destinations.insert(cookie, destination);
                }
                Probe::More if bytes.len() < HANDSHAKE_LIMIT && self.pending.len() < 8192 => {
                    if offset == 0 {
                        prefix.extend_from_slice(payload);
                    }
                    self.pending.insert(cookie, (now, prefix));
                }
                _ => {}
            }
        }
    }

    pub fn get(&self, key: &PeerKey) -> Option<&Destination> {
        self.destinations.get(&key.socket_cookie)
    }
}

fn cookie_offset() -> Result<u32> {
    use btfparse::{Error, ErrorKind, Offset, Readable, TypeInformation};
    struct Btf(Vec<u8>);
    impl Readable for Btf {
        fn read(&self, offset: u64, buffer: &mut [u8]) -> btfparse::Result<()> {
            let data = self.0.get(offset as usize..).and_then(|bytes| bytes.get(..buffer.len()))
                .ok_or_else(|| Error::new(ErrorKind::EOF, "BTF offset out of range"))?;
            buffer.copy_from_slice(data);
            Ok(())
        }
    }
    let btf = TypeInformation::new(&Btf(std::fs::read("/sys/kernel/btf/vmlinux")?))
        .map_err(|err| anyhow::anyhow!("读取内核 BTF: {err:?}"))?;
    let sock = btf.id_of("sock").context("内核 BTF 缺少 sock 类型")?;
    let (_, Offset::ByteOffset(offset)) = btf.offset_of(sock, "__sk_common.skc_cookie.counter")
        .map_err(|err| anyhow::anyhow!("读取 socket cookie 偏移: {err:?}"))? else {
        anyhow::bail!("无法定位内核 socket cookie");
    };
    ensure!(offset != 0, "socket cookie 偏移无效");
    Ok(offset)
}

#[derive(Default)]
enum Probe {
    More,
    #[default]
    Unknown,
    Found(Destination),
}

fn inspect(data: &[u8]) -> Probe {
    match data.first() {
        Some(22) => inspect_tls(data),
        Some(b'A'..=b'Z') => inspect_http(data),
        None => Probe::More,
        _ => Probe::Unknown,
    }
}

fn inspect_http(data: &[u8]) -> Probe {
    let Some((first, headers)) = split_line(data) else {
        return Probe::More;
    };
    let Ok(first) = std::str::from_utf8(first) else {
        return Probe::Unknown;
    };
    let mut fields = first.split(' ');
    let (Some(method), Some(target), Some(version), None) = (fields.next(), fields.next(), fields.next(), fields.next()) else {
        return Probe::Unknown;
    };
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Probe::Unknown;
    }
    if method == "CONNECT" {
        return authority_host(target, true).map(|host| Destination { host, source: "http_connect" }).map_or(Probe::Unknown, Probe::Found);
    }
    if !matches!(method, "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "OPTIONS" | "DELETE" | "TRACE") {
        return Probe::Unknown;
    }
    let mut remaining = headers;
    let mut host = None;
    while let Some((line, rest)) = split_line(remaining) {
        if line.is_empty() {
            return host.map(|host| Probe::Found(Destination { host, source: "http_host" })).unwrap_or_default();
        }
        if line.get(..5).is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"host:")) {
            if host.is_some() {
                return Probe::Unknown;
            }
            host = std::str::from_utf8(&line[5..]).ok().and_then(|value| authority_host(value.trim_ascii(), false));
            if host.is_none() {
                return Probe::Unknown;
            }
        }
        remaining = rest;
    }
    Probe::More
}

fn split_line(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let i = data.iter().position(|byte| *byte == b'\n')?;
    Some((data[..i].strip_suffix(b"\r")?, &data[i + 1..]))
}

fn authority_host(authority: &str, require_port: bool) -> Option<String> {
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (ip, suffix) = bracketed.split_once(']')?;
        if require_port || !suffix.is_empty() {
            suffix.strip_prefix(':')?.parse::<u16>().ok()?;
        }
        return Some(ip.parse::<std::net::Ipv6Addr>().ok()?.to_string());
    }
    let host = if let Some((host, port)) = authority.split_once(':') {
        port.parse::<u16>().ok()?;
        host
    } else if require_port {
        return None;
    } else {
        authority
    };
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    domain(host.as_bytes())
}

fn domain(bytes: &[u8]) -> Option<String> {
    let name = std::str::from_utf8(bytes).ok()?.trim_end_matches('.');
    if name.len() > 253 || name.split('.').any(|label| {
        label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-')
            || !label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    }) {
        return None;
    }
    Some(name.to_ascii_lowercase())
}

fn inspect_tls(mut data: &[u8]) -> Probe {
    let mut joined = Vec::new();
    while let Some((header, rest)) = data.split_at_checked(5) {
        if header[0] != 22 || header[1] != 3 {
            return Probe::Unknown;
        }
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if len == 0 || len > HANDSHAKE_LIMIT - 5 {
            return Probe::Unknown;
        }
        let Some((chunk, remaining)) = rest.split_at_checked(len) else {
            return Probe::More;
        };
        let fragment = if joined.is_empty() {
            chunk
        } else {
            joined.extend_from_slice(chunk);
            &joined
        };
        if let Some(result) = client_hello(fragment) {
            return result;
        }
        if joined.is_empty() {
            joined.extend_from_slice(chunk);
        }
        data = remaining;
    }
    Probe::More
}

/// None means the handshake spans more TLS records.
fn client_hello(data: &[u8]) -> Option<Probe> {
    let (header, data) = data.split_at_checked(4)?;
    if header[0] != 1 {
        return Some(Probe::Unknown);
    }
    let len = u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize;
    if len > HANDSHAKE_LIMIT - 9 {
        return Some(Probe::Unknown);
    }
    let hello = data.get(..len)?;
    Some(sni(hello).map(|host| Probe::Found(Destination { host, source: "tls_sni" })).unwrap_or_default())
}

fn sni(hello: &[u8]) -> Option<String> {
    fn vector(data: &mut &[u8], wide: bool) -> Option<usize> {
        let (len, rest) = data.split_at_checked(if wide { 2 } else { 1 })?;
        *data = rest;
        Some(if wide { u16::from_be_bytes([len[0], len[1]]) as usize } else { len[0] as usize })
    }
    let mut data = hello.get(34..)?; // version + random
    for wide in [false, true, false] { // session ID, cipher suites, compression methods
        let len = vector(&mut data, wide)?;
        data = data.get(len..)?;
    }
    let len = vector(&mut data, true)?;
    let mut extensions = data.get(..len)?;
    let mut name = None;
    while !extensions.is_empty() {
        let kind = vector(&mut extensions, true)?;
        let len = vector(&mut extensions, true)?;
        let (mut value, rest) = extensions.split_at_checked(len)?;
        extensions = rest;
        match kind {
            0xfe0d => return None, // ECH: the outer name can be a cover name.
            0 => {
                let len = vector(&mut value, true)?;
                let mut names = value.get(..len)?;
                while !names.is_empty() {
                    let kind = vector(&mut names, false)?;
                    let len = vector(&mut names, true)?;
                    let (value, rest) = names.split_at_checked(len)?;
                    if kind == 0 {
                        name = domain(value);
                        break;
                    }
                    names = rest;
                }
            }
            _ => {}
        }
    }
    name
}

#[cfg(test)]
mod tests {
    use super::{Probe, inspect};

    fn target(data: &[u8]) -> Option<(String, &'static str)> {
        match inspect(data) {
            Probe::Found(destination) => Some((destination.host, destination.source)),
            _ => None,
        }
    }

    #[test]
    fn connect_and_http_host_are_read_from_the_protocol() {
        assert!(matches!(inspect(b"CONNECT example."), Probe::More));
        assert_eq!(target(b"CONNECT API.Example:443 HTTP/1.1\r\n"), Some(("api.example".into(), "http_connect")));
        assert_eq!(target(b"CONNECT [2001:db8::1]:443 HTTP/1.1\r\n"), Some(("2001:db8::1".into(), "http_connect")));
        assert_eq!(target(b"GET / HTTP/1.1\r\nhOsT: Web.Example:80\r\n\r\n"), Some(("web.example".into(), "http_host")));
        assert_eq!(target(b"GET / HTTP/1.1\r\nHost: one.example\r\nHost: two.example\r\n\r\n"), None);
    }

    fn record(fragment: &[u8]) -> Vec<u8> {
        let mut record = vec![22, 3, 1];
        record.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
        record.extend_from_slice(fragment);
        record
    }

    fn hello(ech: bool) -> Vec<u8> {
        let mut extensions = b"\0\0\0\x10\0\x0e\0\0\x0bapi.example".to_vec();
        if ech {
            extensions.extend_from_slice(&[0xfe, 0x0d, 0, 0]);
        }
        let mut body = vec![0; 34];
        body.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        let mut message = vec![1, 0, 0, body.len() as u8];
        message.extend(body);
        message
    }

    #[test]
    fn fragmented_client_hello_and_encrypted_name() {
        let message = hello(false);
        let mut tls = record(&message[..16]);
        assert!(matches!(inspect(&tls), Probe::More));
        tls.extend(record(&message[16..]));
        assert_eq!(target(&tls), Some(("api.example".into(), "tls_sni")));
        assert_eq!(target(&record(&hello(true))), None);
    }
}
