#![no_std]
#![no_main]

//! procnet 内核侧探针（Rust/aya-ebpf 实现）。
//!
//! stash 模式：kretprobe 里输入参数寄存器已被函数
//! 执行过程破坏，读不到入参；但返回值有效。所以 kprobe（入口）把 sock 指针按
//! pid_tgid 存进 SK_STASH，kretprobe 里按 current pid_tgid 取回再记账。
//! 低 32 位是 tid（线程级唯一），同一线程的 send/recv 嵌套调用不会串。

use aya_ebpf::{
    EbpfContext as _,
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_probe_read_kernel,
        bpf_probe_read_kernel_buf,
    },
    macros::{kprobe, kretprobe, map},
    maps::{HashMap, LruHashMap},
    programs::{ProbeContext, RetProbeContext},
};
use procnet_types::{AF_INET, AF_INET6, PeerKey, PeerVal, ProcVal};

mod handshake;

// struct sock 内偏移（x86_64，vmlinux.h 的 sock_common 前缀，CONFIG_NET_NS=y）：
//     0: skc_daddr    (__be32，网络序)
//    12: skc_dport    (__be16，网络序)
//    16: skc_family   (u16)
//    56: skc_v6_daddr (16 字节)
// 内核大版本升级后若 sock_common 布局变化，需对照新的 vmlinux.h 重新核对。
const OFF_DADDR4: u64 = 0;
const OFF_DPORT: u64 = 12;
const OFF_FAMILY: u64 = 16;
const OFF_DADDR6: u64 = 56;

#[map]
static PROC_STATS: HashMap<u64, ProcVal> = HashMap::with_max_entries(4096, 0);

#[map]
static PEER_STATS: LruHashMap<PeerKey, PeerVal> = LruHashMap::with_max_entries(8192, 0);

#[map]
static SK_STASH: LruHashMap<u64, u64> = LruHashMap::with_max_entries(4096, 0);

#[inline(always)]
fn stash_sk(sk: u64) {
    let pkey = bpf_get_current_pid_tgid();
    let _ = SK_STASH.insert(&pkey, &sk, 0);
}

#[inline(always)]
fn unstash_sk() -> Option<u64> {
    let pkey = bpf_get_current_pid_tgid();
    let sp = SK_STASH.get_ptr(&pkey)?;
    let sk = unsafe { *sp };
    let _ = SK_STASH.remove(&pkey);
    Some(sk)
}

// 从寄存器取出的指针必须经 probe_read 读，直接解引用会被 verifier 拒绝。
#[inline(always)]
unsafe fn read_u16(sk: u64, off: u64) -> Option<u16> {
    bpf_probe_read_kernel(((sk + off) as *const u16)).ok()
}

#[inline(always)]
unsafe fn read_bytes(sk: u64, off: u64, dst: &mut [u8]) {
    let _ = bpf_probe_read_kernel_buf((sk + off) as *const u8, dst);
}

/// 记一次字节收发：rx=false 发送 / true 接收
#[inline(always)]
fn account(bytes: u64, rx: bool, sk: Option<u64>, tcp: bool) {
    // 按进程（tgid）聚合，避免同进程多线程产生重复行。
    // SK_STASH 仍用完整 pid_tgid：kprobe/kretprobe 需线程级配对。
    let pkey = bpf_get_current_pid_tgid() >> 32;

    // 每进程聚合：没有条目就先建（带上 comm）
    if PROC_STATS.get_ptr(&pkey).is_none() {
        let mut nv = ProcVal::ZERO;
        if let Ok(comm) = bpf_get_current_comm() {
            nv.comm = comm;
        }
        let _ = PROC_STATS.insert(&pkey, &nv, 0);
    }
    if let Some(pv) = PROC_STATS.get_ptr_mut(&pkey) {
        unsafe {
            if rx {
                (*pv).rx = (*pv).rx.saturating_add(bytes);
            } else {
                (*pv).tx = (*pv).tx.saturating_add(bytes);
            }
        }
    }

    // 每(进程, 对端)聚合。未 connect 的 UDP 地址为 0，用户态显示 ?（已知限制）
    let mut pk = PeerKey::ZERO;
    pk.protocol = if tcp { 6 } else { 17 };
    pk.pid_tgid = pkey;
    if let Some(sk) = sk {
        if tcp {
            pk.socket_cookie = handshake::socket_cookie(sk);
        }
        unsafe {
            let fam = read_u16(sk, OFF_FAMILY).unwrap_or(0);
            if fam == AF_INET6 {
                read_bytes(sk, OFF_DADDR6, &mut pk.daddr);
            } else if fam == AF_INET {
                read_bytes(sk, OFF_DADDR4, &mut pk.daddr[..4]);
            }
            pk.family = fam as u32;
            if let Some(dp) = read_u16(sk, OFF_DPORT) {
                pk.dport = dp;
            }
        }
    }
    if PEER_STATS.get_ptr(&pk).is_none() {
        let _ = PEER_STATS.insert(&pk, &PeerVal::ZERO, 0);
    }
    if let Some(qv) = PEER_STATS.get_ptr_mut(&pk) {
        unsafe {
            if rx {
                (*qv).rx = (*qv).rx.saturating_add(bytes);
            } else {
                (*qv).tx = (*qv).tx.saturating_add(bytes);
            }
        }
    }
}

// ---- TCP sendmsg：入口暂存 sock，返回时记账 ----
#[kprobe]
fn k_tcp_sendmsg(ctx: ProbeContext) -> u32 {
    if let Some(sk) = ctx.arg::<u64>(0) {
        stash_sk(sk);
    }
    0
}

#[kretprobe]
fn r_tcp_sendmsg(ctx: RetProbeContext) -> u32 {
    let ret: i32 = ctx.ret();
    if ret > 0 {
        account(ret as u64, false, unstash_sk(), true);
    }
    0
}

// ---- TCP recvmsg ----
#[kprobe]
fn k_tcp_recvmsg(ctx: ProbeContext) -> u32 {
    if let Some(sk) = ctx.arg::<u64>(0) {
        stash_sk(sk);
    }
    0
}

#[kretprobe]
fn r_tcp_recvmsg(ctx: RetProbeContext) -> u32 {
    let ret: i32 = ctx.ret();
    if ret > 0 {
        account(ret as u64, true, unstash_sk(), true);
    }
    0
}

// ---- UDP sendmsg ----
#[kprobe]
fn k_udp_sendmsg(ctx: ProbeContext) -> u32 {
    if let Some(sk) = ctx.arg::<u64>(0) {
        stash_sk(sk);
    }
    0
}

#[kretprobe]
fn r_udp_sendmsg(ctx: RetProbeContext) -> u32 {
    let ret: i32 = ctx.ret();
    if ret > 0 {
        account(ret as u64, false, unstash_sk(), false);
    }
    0
}

// ---- UDP recvmsg ----
#[kprobe]
fn k_udp_recvmsg(ctx: ProbeContext) -> u32 {
    if let Some(sk) = ctx.arg::<u64>(0) {
        stash_sk(sk);
    }
    0
}

#[kretprobe]
fn r_udp_recvmsg(ctx: RetProbeContext) -> u32 {
    let ret: i32 = ctx.ret();
    if ret > 0 {
        account(ret as u64, true, unstash_sk(), false);
    }
    0
}

// ---- UDPv6 sendmsg / recvmsg：原生 IPv6 UDP 走 udpv6_* 符号，
// IPv4 的 udp_sendmsg/recvmsg 抓不到 v6 流量（内核 net/ipv6/udp.c）----
#[kprobe]
fn k_udpv6_sendmsg(ctx: ProbeContext) -> u32 {
    if let Some(sk) = ctx.arg::<u64>(0) {
        stash_sk(sk);
    }
    0
}

#[kretprobe]
fn r_udpv6_sendmsg(ctx: RetProbeContext) -> u32 {
    let ret: i32 = ctx.ret();
    if ret > 0 {
        account(ret as u64, false, unstash_sk(), false);
    }
    0
}

#[kprobe]
fn k_udpv6_recvmsg(ctx: ProbeContext) -> u32 {
    if let Some(sk) = ctx.arg::<u64>(0) {
        stash_sk(sk);
    }
    0
}

#[kretprobe]
fn r_udpv6_recvmsg(ctx: RetProbeContext) -> u32 {
    let ret: i32 = ctx.ret();
    if ret > 0 {
        account(ret as u64, true, unstash_sk(), false);
    }
    0
}

// ---- TCP connect：只数连接数（proc_val.conns）----
#[kprobe]
fn k_tcp_connect(ctx: ProbeContext) -> u32 {
    let _ = ctx;
    let pkey = bpf_get_current_pid_tgid() >> 32; // 按进程聚合
    if PROC_STATS.get_ptr(&pkey).is_none() {
        let mut nv = ProcVal::ZERO;
        if let Ok(comm) = bpf_get_current_comm() {
            nv.comm = comm;
        }
        let _ = PROC_STATS.insert(&pkey, &nv, 0);
    }
    if let Some(pv) = PROC_STATS.get_ptr_mut(&pkey) {
        unsafe {
            (*pv).conns = (*pv).conns.saturating_add(1);
        }
    }
    0
}

// ---- UDPv6 connect：补 v6 连接计数 ----
#[kprobe]
fn k_udpv6_connect(ctx: ProbeContext) -> u32 {
    let _ = ctx;
    let pkey = bpf_get_current_pid_tgid() >> 32;
    if PROC_STATS.get_ptr(&pkey).is_none() {
        let mut nv = ProcVal::ZERO;
        if let Ok(comm) = bpf_get_current_comm() {
            nv.comm = comm;
        }
        let _ = PROC_STATS.insert(&pkey, &nv, 0);
    }
    if let Some(pv) = PROC_STATS.get_ptr_mut(&pkey) {
        unsafe {
            (*pv).conns = (*pv).conns.saturating_add(1);
        }
    }
    0
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
