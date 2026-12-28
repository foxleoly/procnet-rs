#![no_std]

//! 内核侧与用户态共享的类型定义（镜像 C 版 common.h）。
//! 布局必须与 C 版完全一致：BPF map 的 key/value 按字节比较与拷贝。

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
/// 显式 _tail 补齐到 40 字节，与 C 的 sizeof(struct peer_key) 一致。
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerKey {
    pub pid_tgid: u64,
    pub family: u32,
    pub pad: u32,
    pub daddr: [u8; 16],
    pub dport: u16, // 网络字节序（skc_dport 原样）
    pub pad2: u16,
    pub _tail: [u8; 4],
}

impl PeerKey {
    pub const ZERO: Self = Self { pid_tgid: 0, family: 0, pad: 0, daddr: [0; 16], dport: 0, pad2: 0, _tail: [0; 4] };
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

#[cfg(feature = "pod")]
mod pod_impls {
    use super::{PeerKey, PeerVal, ProcVal};
    // SAFETY: repr(C)、无指针、无未初始化字节（内核侧构造时全字段置零）。
    unsafe impl aya::Pod for PeerKey {}
    unsafe impl aya::Pod for PeerVal {}
    unsafe impl aya::Pod for ProcVal {}
}
