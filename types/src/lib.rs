#![no_std]

//! 内核侧与用户态共享的类型定义。
//! BPF map 的 key/value 按字节比较与拷贝，布局必须保持字节级稳定。

pub const COMM_LEN: usize = 16;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;

/// 每进程聚合（key = pid_tgid，见 bpf_get_current_pid_tgid）
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProcVal {
    pub comm: [u8; COMM_LEN],
    pub tx: u64,
    pub rx: u64,
    pub conns: u64,
}

impl ProcVal {
    pub const ZERO: Self = Self { comm: [0; COMM_LEN], tx: 0, rx: 0, conns: 0 };
}

/// 每(进程, 对端)聚合。daddr 统一 16 字节：IPv4 存前 4 字节（网络序），IPv6 占满。
/// TCP 可按 socket cookie 区分连接，显式 _tail 补齐到 48 字节。
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerKey {
    pub pid_tgid: u64,
    pub socket_cookie: u64,
    pub family: u32,
    pub protocol: u32,
    pub daddr: [u8; 16],
    pub dport: u16, // 网络字节序（skc_dport 原样）
    pub pad2: u16,
    pub _tail: [u8; 4],
}

impl PeerKey {
    pub const ZERO: Self = Self { pid_tgid: 0, socket_cookie: 0, family: 0, protocol: 0, daddr: [0; 16], dport: 0, pad2: 0, _tail: [0; 4] };
}

/// 每(进程, 对端)字节计数
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PeerVal {
    pub tx: u64,
    pub rx: u64,
}

impl PeerVal {
    pub const ZERO: Self = Self { tx: 0, rx: 0 };
}

pub const HANDSHAKE_LIMIT: usize = 8192;

/// Header of a ring buffer event, followed by `len` bytes from the TCP stream.
#[repr(C)]
pub struct HandshakeChunk {
    pub socket_cookie: u64,
    pub offset: u32,
    pub len: u32,
}

#[cfg(feature = "pod")]
mod pod_impls {
    use super::{PeerKey, PeerVal, ProcVal};
    // SAFETY: repr(C)、无指针、无未初始化字节（内核侧构造时全字段置零）。
    unsafe impl aya::Pod for PeerKey {}
    unsafe impl aya::Pod for PeerVal {}
    unsafe impl aya::Pod for ProcVal {}
}
