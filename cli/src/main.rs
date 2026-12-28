//! procnet — 按进程 × 目的IP 的网络流量记账（Rust/aya 版，镜像 C 版语义）。
//!
//! 模式：
//!   procnet [snap] [秒]    每进程累计统计（默认 5 秒）
//!   procnet peers [秒]     每进程 × 目的IP:端口 + ASN 归属（默认 5 秒）
//!   procnet watch          每 2 秒增量刷新（Ctrl-C 退出）
//!   procnet iface [秒]     按网卡流量（读 /proc/net/dev，无需 root）
//!   procnet asn <ip>...    单次 IP→ASN 查询（无需 root、不加载 BPF）

use std::collections::HashMap;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use procnet_core::asn::AsnInfo;
use procnet_core::fmt::{comm_of, dst_ip, fmt_bytes, is_private};
use procnet_types::{PeerKey, PeerVal, ProcVal};

const EBPF: &[u8] = include_bytes!("../../ebpf/target/bpfel-unknown-none/release/procnet-ebpf");

/// (程序名, 内核函数名)：kretprobe 与对应 kprobe 挂同一函数
const PROBES: [(&str, &str); 9] = [
    ("k_tcp_sendmsg", "tcp_sendmsg"),
    ("r_tcp_sendmsg", "tcp_sendmsg"),
    ("k_tcp_recvmsg", "tcp_recvmsg"),
    ("r_tcp_recvmsg", "tcp_recvmsg"),
    ("k_udp_sendmsg", "udp_sendmsg"),
    ("r_udp_sendmsg", "udp_sendmsg"),
    ("k_udp_recvmsg", "udp_recvmsg"),
    ("r_udp_recvmsg", "udp_recvmsg"),
    ("k_tcp_connect", "tcp_connect"),
];

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(|s| s.as_str()).unwrap_or("snap");
    match mode {
        "snap" => run_snap(parse_secs(args.get(1), 5)?),
        "peers" => run_peers(parse_secs(args.get(1), 5)?),
        "watch" => run_watch(),
        "iface" => run_iface(parse_secs(args.get(1), 2)?),
        "asn" => {
            if args.len() < 2 {
                bail!("用法: procnet asn <ip>...");
            }
            run_asn(&args[1..])
        }
        "-h" | "--help" | "help" => {
            usage();
            Ok(())
        }
        other => bail!("未知模式: {other}（-h 查看用法）"),
    }
}

fn parse_secs(arg: Option<&String>, default: usize) -> Result<usize> {
    match arg {
        None => Ok(default),
        Some(s) => {
            let n: usize = s.parse().map_err(|_| anyhow::anyhow!("秒数无效: {s}"))?;
            if !(1..=3600).contains(&n) {
                bail!("秒数需在 1..=3600");
            }
            Ok(n)
        }
    }
}

fn usage() {
    println!("procnet — 按进程 × 目的IP 的网络流量记账（eBPF/aya + ip-api.com ASN）");
    println!();
    println!("用法:");
    println!("  procnet [snap] [秒]    每进程累计统计（默认 5 秒，需 root）");
    println!("  procnet peers [秒]     每进程 × 目的IP:端口 + ASN 归属（默认 5 秒，需 root）");
    println!("  procnet watch          每 2 秒增量刷新（需 root）");
    println!("  procnet iface [秒]     按网卡流量（读 /proc/net/dev，无需 root）");
    println!("  procnet asn <ip>...    单次 IP→ASN 查询（无需 root）");
}

fn require_root() -> Result<()> {
    // SAFETY: libc::geteuid 是纯读取
    if unsafe { libc::geteuid() } != 0 {
        bail!("需要 root 权限（试试 sudo）");
    }
    Ok(())
}

fn load_bpf() -> Result<aya::Ebpf> {
    let mut bpf = aya::Ebpf::load(EBPF).context("加载 eBPF 对象失败")?;
    for (prog, func) in PROBES {
        let p: &mut aya::programs::KProbe = bpf
            .program_mut(prog)
            .map(|p| p)
            .context(format!("找不到程序 {prog}"))?
            .try_into()?;
        p.load().with_context(|| format!("装载 {prog} 失败"))?;
        p.attach(func, 0).with_context(|| format!("附加 {prog} → {func} 失败"))?;
    }
    Ok(bpf)
}

fn read_procs(bpf: &mut aya::Ebpf) -> Result<Vec<(u64, ProcVal)>> {
    let m = bpf.map_mut("PROC_STATS").context("找不到 PROC_STATS map")?;
    let map: aya::maps::HashMap<_, u64, ProcVal> = m.try_into()?;
    let mut out = Vec::new();
    for item in map.iter() {
        out.push(item?);
    }
    Ok(out)
}

fn read_peers(bpf: &mut aya::Ebpf) -> Result<Vec<(PeerKey, PeerVal)>> {
    let m = bpf.map_mut("PEER_STATS").context("找不到 PEER_STATS map")?;
    let map: aya::maps::HashMap<_, PeerKey, PeerVal> = m.try_into()?;
    let mut out = Vec::new();
    for item in map.iter() {
        out.push(item?);
    }
    Ok(out)
}

fn run_snap(secs: usize) -> Result<()> {
    require_root()?;
    let mut bpf = load_bpf()?;
    println!("采集中… {secs} 秒");
    std::thread::sleep(Duration::from_secs(secs as u64));
    let procs = read_procs(&mut bpf)?;
    print_snap_table(&procs);
    Ok(())
}

fn print_snap_table(procs: &[(u64, ProcVal)]) {
    println!(
        "{:<8} {:<16} {:>10} {:>10} {:>8}",
        "PID", "COMM", "TX", "RX", "CONNS"
    );
    let mut rows: Vec<&(u64, ProcVal)> = procs.iter().collect();
    if rows.is_empty() {
        println!("  (无)");
        return;
    }
    rows.sort_by_key(|(_, v)| std::cmp::Reverse(v.tx.saturating_add(v.rx)));
    for (pid_tgid, v) in rows {
        println!(
            "{:<8} {:<16} {:>10} {:>10} {:>8}",
            *pid_tgid as u32,
            comm_of(&v.comm),
            fmt_bytes(v.tx),
            fmt_bytes(v.rx),
            v.conns
        );
    }
}

fn run_peers(secs: usize) -> Result<()> {
    require_root()?;
    let mut bpf = load_bpf()?;
    println!("采集中… {secs} 秒");
    std::thread::sleep(Duration::from_secs(secs as u64));
    let procs = read_procs(&mut bpf)?;
    let peers = read_peers(&mut bpf)?;

    // comm 查找表（peers 表要显示进程名）
    let comm_by_pid: HashMap<u64, [u8; 16]> =
        procs.into_iter().map(|(k, v)| (k, v.comm)).collect();

    // 收集公网目的 IP（私网/未连接不查、绝不外发）
    let mut ips: Vec<String> = Vec::new();
    for (k, _) in &peers {
        if let Some(ip) = dst_ip(k.family, &k.daddr) {
            if !is_private(&ip) && !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
    let asn_map: HashMap<String, Option<AsnInfo>> = procnet_core::asn::resolve_batch(&ips);

    print_peers_table(&peers, &comm_by_pid, &asn_map);
    if !ips.is_empty() {
        println!();
        println!("# IP 归属数据: ip-api.com（私网地址不查询）");
    }
    Ok(())
}

fn print_peers_table(
    peers: &[(PeerKey, PeerVal)],
    comm_by_pid: &HashMap<u64, [u8; 16]>,
    asn_map: &HashMap<String, Option<AsnInfo>>,
) {
    println!(
        "{:<8} {:<16} {:<40} {:>10} {:>10} {:<38}",
        "PID", "COMM", "DST", "TX", "RX", "ASN/归属"
    );
    let mut rows: Vec<&(PeerKey, PeerVal)> = peers.iter().collect();
    if rows.is_empty() {
        println!("  (无)");
        return;
    }
    rows.sort_by_key(|(_, v)| std::cmp::Reverse(v.tx.saturating_add(v.rx)));
    for (k, v) in rows {
        let pid = k.pid_tgid as u32;
        let comm = comm_by_pid
            .get(&k.pid_tgid)
            .map(|c| comm_of(c))
            .unwrap_or_else(|| "?".to_string());
        let port = u16::from_be(k.dport);
        let (dst, asn_cell) = match dst_ip(k.family, &k.daddr) {
            None => ("0.0.0.0:0".to_string(), "未连接".to_string()),
            Some(ip) => {
                let asn_cell = if is_private(&ip) {
                    "内网/保留".to_string()
                } else {
                    match asn_map.get(&ip) {
                        Some(Some(info)) => info.display(),
                        _ => "-".to_string(),
                    }
                };
                (format!("{ip}:{port}"), asn_cell)
            }
        };
        let asn_trunc: String = asn_cell.chars().take(36).collect();
        println!(
            "{:<8} {:<16} {:<40} {:>10} {:>10} {:<38}",
            pid, comm, dst, fmt_bytes(v.tx), fmt_bytes(v.rx), asn_trunc
        );
    }
}

fn run_watch() -> Result<()> {
    require_root()?;
    let mut bpf = load_bpf()?;
    println!("watch 模式：每 2 秒显示增量（Ctrl-C 退出）");
    let mut prev: HashMap<u64, (u64, u64, u64)> = HashMap::new();
    loop {
        std::thread::sleep(Duration::from_secs(2));
        let procs = read_procs(&mut bpf)?;
        let mut rows: Vec<(u32, String, u64, u64, u64)> = Vec::new();
        for (pid_tgid, v) in &procs {
            let p = prev.get(pid_tgid).copied().unwrap_or((0, 0, 0));
            let dtx = v.tx.saturating_sub(p.0);
            let drx = v.rx.saturating_sub(p.1);
            let dc = v.conns.saturating_sub(p.2);
            if dtx + drx + dc > 0 {
                rows.push((
                    *pid_tgid as u32,
                    comm_of(&v.comm),
                    dtx,
                    drx,
                    dc,
                ));
            }
        }
        // 更新基线
        prev.clear();
        for (pid_tgid, v) in &procs {
            prev.insert(*pid_tgid, (v.tx, v.rx, v.conns));
        }
        rows.sort_by_key(|(_, _, dtx, drx, _)| std::cmp::Reverse(dtx.saturating_add(*drx)));
        println!(
            "{:<8} {:<16} {:>10} {:>10} {:>8}",
            "PID", "COMM", "TX", "RX", "CONNS"
        );
        if rows.is_empty() {
            println!("  (无活动)");
        }
        for (pid, comm, dtx, drx, dc) in &rows {
            println!(
                "{:<8} {:<16} {:>10} {:>10} {:>8}",
                pid, comm, fmt_bytes(*dtx), fmt_bytes(*drx), dc
            );
        }
    }
}

fn run_iface(secs: usize) -> Result<()> {
    let a = read_netdev()?;
    if secs > 0 {
        println!("采集中… {secs} 秒");
        std::thread::sleep(Duration::from_secs(secs as u64));
    }
    let b = read_netdev()?;
    println!(
        "{:<12} {:>12} {:>12} {:>12} {:>12}",
        "IFACE", "RX", "TX", "RX/s", "TX/s"
    );
    let secs_f = secs.max(1) as f64;
    for (name, rx, tx) in &b {
        let prev = a.iter().find(|(n, _, _)| n == name);
        let (srx, stx) = match prev {
            Some((_, prx, ptx)) => (rx.saturating_sub(*prx), tx.saturating_sub(*ptx)),
            None => (0, 0),
        };
        let rate = |v: u64| {
            if secs == 0 {
                fmt_bytes(v)
            } else {
                format!("{}/s", fmt_bytes((v as f64 / secs_f) as u64))
            }
        };
        println!(
            "{:<12} {:>12} {:>12} {:>12} {:>12}",
            name,
            fmt_bytes(*rx),
            fmt_bytes(*tx),
            rate(srx),
            rate(stx)
        );
    }
    Ok(())
}

fn read_netdev() -> Result<Vec<(String, u64, u64)>> {
    let content = std::fs::read_to_string("/proc/net/dev").context("读 /proc/net/dev 失败")?;
    let mut out = Vec::new();
    for line in content.lines().skip(2) {
        let (name, rest) = line.split_once(':').context("格式异常")?;
        let f: Vec<&str> = rest.split_whitespace().collect();
        if f.len() >= 16 {
            let rx: u64 = f[0].parse().unwrap_or(0);
            let tx: u64 = f[8].parse().unwrap_or(0);
            out.push((name.trim().to_string(), rx, tx));
        }
    }
    Ok(out)
}

fn run_asn(ips: &[String]) -> Result<()> {
    let mut results: Vec<(String, String)> = Vec::new();
    let mut public: Vec<String> = Vec::new();
    for ip in ips {
        let t = ip.trim().to_lowercase();
        if t == "0.0.0.0" || t == "::" {
            results.push((ip.clone(), "未连接".to_string()));
            continue;
        }
        // ::ffff:x.x.x.x 按 IPv4 处理
        let norm = if let Some(v4) = t.strip_prefix("::ffff:") {
            if !v4.contains(':') {
                v4.to_string()
            } else {
                t.clone()
            }
        } else {
            t.clone()
        };
        if is_private(&norm) {
            results.push((ip.clone(), "内网/保留".to_string()));
            continue;
        }
        public.push(norm);
    }
    let asn_map = procnet_core::asn::resolve_batch(&public);
    for ip in &public {
        let cell = match asn_map.get(ip) {
            Some(Some(info)) => info.display(),
            _ => "-".to_string(),
        };
        results.push((ip.clone(), cell));
    }
    for (ip, cell) in &results {
        println!("{:<20} {}", ip, cell);
    }
    if !public.is_empty() {
        println!();
        println!("# IP 归属数据: ip-api.com");
    }
    Ok(())
}
