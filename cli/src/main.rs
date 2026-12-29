//! procnet — 按进程 × 目的IP 的网络流量记账（Rust/aya 实现）。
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
mod api;

use procnet_types::{PeerKey, PeerVal, ProcVal};

const EBPF: &[u8] = include_bytes!("../../ebpf/target/bpfel-unknown-none/release/procnet-ebpf");

/// (程序名, 内核函数名)：kretprobe 与对应 kprobe 挂同一函数
const PROBES: [(&str, &str); 14] = [
    ("k_tcp_sendmsg", "tcp_sendmsg"),
    ("r_tcp_sendmsg", "tcp_sendmsg"),
    ("k_tcp_recvmsg", "tcp_recvmsg"),
    ("r_tcp_recvmsg", "tcp_recvmsg"),
    ("k_udp_sendmsg", "udp_sendmsg"),
    ("r_udp_sendmsg", "udp_sendmsg"),
    ("k_udp_recvmsg", "udp_recvmsg"),
    ("r_udp_recvmsg", "udp_recvmsg"),
    // 原生 IPv6 UDP（net/ipv6/udp.c），IPv4 udp_* 抓不到 v6 流量
    ("k_udpv6_sendmsg", "udpv6_sendmsg"),
    ("r_udpv6_sendmsg", "udpv6_sendmsg"),
    ("k_udpv6_recvmsg", "udpv6_recvmsg"),
    ("r_udpv6_recvmsg", "udpv6_recvmsg"),
    ("k_tcp_connect", "tcp_connect"),
    ("k_udpv6_connect", "udpv6_connect"),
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
        "whois" => {
            if args.len() < 2 {
                bail!("用法: procnet whois <ip>...（深查，逐个走在线源）");
            }
            run_whois(&args[1..])
        }
        "config" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("list");
            match sub {
                "set" => {
                    if args.len() < 4 {
                        bail!("用法: procnet config set <源> <key>（源: ipinfo/iplocate/ipip/ipfo）");
                    }
                    procnet_core::config::set(&args[2], &args[3])?;
                    println!("已写入: {}={}", args[2], procnet_core::config::mask(&args[3]));
                }
                "rm" => {
                    if args.len() < 3 {
                        bail!("用法: procnet config rm <源>");
                    }
                    procnet_core::config::rm(&args[2])?;
                    println!("已删除: {}", args[2]);
                }
                "list" => {
                    let cfg = procnet_core::config::load()?;
                    let d = procnet_core::config::describe(&cfg);
                    if d.is_empty() {
                        println!("（未配置任何源的 key；免 key 源: ip-api/RIPEstat/iplocate(单查)/ipinfo(匿名)/ip138）");
                    } else {
                        for (s, k) in d {
                            println!("{:<10} {}", s, k.unwrap_or_default());
                        }
                    }
                }
                "test" => {
                    if args.len() < 3 {
                        bail!("用法: procnet config test <源>");
                    }
                    test_source(&args[2])?;
                }
                other => bail!("config 子命令: set / rm / list / test（得到: {other}）"),
            }
            Ok(())
        }
        "log" => {
            let interval = parse_secs(args.get(1), 2)?;
            let duration = parse_secs(args.get(2), 0)?;
            run_log(interval, duration)
        }
        "api" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("serve");
            match sub {
                "serve" => api::serve(&args[2..]),
                "token" => api::token_cmd(&args[2..]),
                "-h" | "--help" | "help" => {
                    api::usage_api();
                    Ok(())
                }
                other => bail!("api 子命令: serve / token（得到: {other}；api -h 看用法）"),
            }
        }
        "token" => {
            // 顶层别名，等价于 `api token`（命令行直接创建/删除 API token）
            if args.get(1).is_none() {
                api::usage_api();
                Ok(())
            } else {
                api::token_cmd(&args[1..])
            }
        }
        "query" => {
            let mut last: i64 = 3600;
            let mut pid: u32 = 0;
            let mut by_peer = false;
            let mut top: usize = 15;
            let a: Vec<String> = args.iter().skip(1).cloned().collect();
            let mut i = 0;
            while i < a.len() {
                match a[i].as_str() {
                    "--pid" => {
                        pid = a.get(i + 1).and_then(|s| s.parse().ok()).unwrap_or(0);
                        i += if a.get(i + 1).is_some() { 2 } else { 1 };
                    }
                    "--last" => {
                        last = a.get(i + 1).and_then(|s| s.parse().ok()).unwrap_or(3600);
                        i += if a.get(i + 1).is_some() { 2 } else { 1 };
                    }
                    "--by" => {
                        if let Some(v) = a.get(i + 1) {
                            by_peer = v == "peer";
                            i += 2;
                        } else {
                            i += 1; // 孤立的 --by 不吞值，也不死循环
                        }
                    }
                    "--top" => {
                        top = a.get(i + 1).and_then(|s| s.parse().ok()).unwrap_or(15);
                        i += if a.get(i + 1).is_some() { 2 } else { 1 };
                    }
                    _ => i += 1,
                }
            }
            run_query(pid, last, by_peer, top)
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
    println!("  procnet asn <ip>...    单次 IP→ASN（本地缓存→ip-api→兜底源，无需 root）");
    println!("  procnet whois <ip>...  IP 深查（逐个走在线源，需配 key）");
    println!("  procnet config set <源> <key> | rm <源> | list | test <源>");
    println!("  procnet log [间隔秒] [持续秒]   周期采集流量增量落 SQLite（需 root）");
    println!("  procnet query [--pid N] [--last N] [--by peer] [--top N]");
    println!("  procnet api serve [--listen ADDR] [--token T]   本地 JSON API（数据源 log 采集的 SQLite）");
    println!("  procnet api token [new|show|delete]   生成/查看/删除 API token（其他端访问本机数据用）");
    println!("  procnet token [new|show|delete]   同上（顶层别名，直接创建/删除）");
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
    let (asn_map, _src_map) = procnet_core::ipintel::resolve_with_source(&ips);

    print_peers_table(&peers, &comm_by_pid, &asn_map);
    if !ips.is_empty() {
        println!();
        println!("# IP 归属: 本地缓存 → ip-api.com → 兜底源（私网地址不查询）");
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
    let (asn_map, src_map) = procnet_core::ipintel::resolve_with_source(&public);
    for ip in &public {
        let cell = match asn_map.get(ip) {
            Some(Some(info)) => info.display(),
            _ => "-".to_string(),
        };
        results.push((ip.clone(), cell));
    }
    for (ip, cell) in &results {
        let s = src_map.get(ip).map(|s| s.as_str()).unwrap_or("-");
        println!("{:<20} {:<34}  [{s}]", ip, cell);
    }
    if !public.is_empty() {
        println!();
        println!("# IP 归属: 本地缓存 → ip-api.com → 兜底源（私网地址不查询）");
    }
    Ok(())
}

/// whois 深查：逐个 IP 走全源链
fn run_whois(ips: &[String]) -> Result<()> {
    // 私网/保留/空地址本地过滤，绝不外发（与 asn 模式一致）
    let mut local: Vec<(String, String)> = Vec::new();
    let mut public: Vec<String> = Vec::new();
    for ip in ips {
        let t = ip.trim().to_lowercase();
        if t.is_empty() || t == "0.0.0.0" || t == "::" {
            local.push((ip.clone(), "未连接".into()));
            continue;
        }
        let norm = if let Some(v4) = t.strip_prefix("::ffff:") {
            if !v4.contains(':') { v4.to_string() } else { t.clone() }
        } else {
            t.clone()
        };
        if procnet_core::fmt::is_private(&norm) {
            local.push((ip.clone(), "内网/保留".into()));
            continue;
        }
        public.push(norm);
    }
    let (m, src_map) = procnet_core::ipintel::resolve_with_source(&public);
    for ip in &public {
        let cell = match m.get(ip) {
            Some(Some(info)) => info.display(),
            _ => "-".to_string(),
        };
        let s = src_map.get(ip).map(|s| s.as_str()).unwrap_or("-");
        println!("{:<20} {:<36}  [来源: {s}]", ip, cell);
    }
    for (ip, cell) in &local {
        println!("{:<20} {:<36}  [本地: {}]", ip, cell, cell);
    }
    Ok(())
}

/// 测试某源可用性（用 8.8.8.8 试查）
fn test_source(source: &str) -> Result<()> {
    if !["ipinfo", "iplocate", "ipip", "ipfo"].contains(&source) {
        bail!("可测试的源: ipinfo/iplocate/ipip/ipfo（ip-api/RIPEstat/ip138 免 key，无需 test）");
    }
    let cfg = procnet_core::config::load()?;
    if !procnet_core::config::has_key(&cfg, source) {
        bail!("{source} 未配置 key（先: procnet config set {source} <key>）");
    }
    let ip = "8.8.8.8".to_string();
    let (m, s) = procnet_core::ipintel::resolve_with_source(std::slice::from_ref(&ip));
    let from = s.get(&ip).cloned().unwrap_or_default();
    match m.get(&ip) {
        Some(Some(info)) => {
            // 只有结果确实来自被测试源才报 OK；被其他源先命中不算数
            if from.starts_with(source) {
                println!("{source} OK → {} （来源: {from}）", info.display());
            } else {
                bail!("{source} 未实际响应——结果被更早的源命中（{from}）。该源可能 key 无效或不可达");
            }
        }
        _ => bail!("{source} 查询 8.8.8.8 失败——检查 key 是否有效或网络可达"),
    }
    Ok(())
}

/// log 模式：周期读 eBPF，把增量写 SQLite
fn run_log(interval: usize, duration: usize) -> Result<()> {
    require_root()?;
    let mut bpf = load_bpf()?;
    let now0 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let end_at = if duration == 0 { i64::MAX } else { now0 + duration as i64 };
    println!(
        "log 模式：每 {interval}s 采集，持续 {duration}s（0=Ctrl-C），写入 SQLite（dirs::config_dir/procnet/procnet.db）"
    );
    let mut conn = procnet_core::db::open()?;
    eprintln!("[log] 数据库: {}", procnet_core::db::db_path().unwrap_or_default().display());
    let mut prev_proc: HashMap<u64, (u64, u64)> = HashMap::new();
    let mut prev_peer: HashMap<(u64, PeerKey), (u64, u64)> = HashMap::new();
    loop {
        std::thread::sleep(Duration::from_secs(interval as u64));
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0) as i64;
        if ts > end_at {
            break;
        }
        let procs = read_procs(&mut bpf)?;
        let peers = read_peers(&mut bpf)?;
        let mut rows: Vec<(u32, String, u64, u64)> = Vec::new();
        for (pid_tgid, v) in &procs {
            let p = prev_proc.get(pid_tgid).copied().unwrap_or((0, 0));
            rows.push((
                *pid_tgid as u32,
                comm_of(&v.comm),
                v.tx.saturating_sub(p.0),
                v.rx.saturating_sub(p.1),
            ));
        }
        if let Err(e) = procnet_core::db::insert_traffic(&mut conn, ts, &rows) {
            eprintln!("[log] 写 traffic 失败: {e}");
        }
        // 回读验证
        let n = procnet_core::db::count_traffic_since(&conn, ts).unwrap_or(0);
        eprintln!("[log] ts={ts} 回读 traffic 新写入 {n} 行（本次 rows={}）", rows.len());
        let comm_by_pid: HashMap<u64, [u8; 16]> =
            procs.iter().map(|(k, v)| (*k, v.comm)).collect();
        let mut prows: Vec<(u32, String, String, u64, u64)> = Vec::new();
        for (k, v) in &peers {
            let key = (k.pid_tgid, *k);
            let p = prev_peer.get(&key).copied().unwrap_or((0, 0));
            let comm = comm_by_pid
                .get(&k.pid_tgid)
                .map(|c| comm_of(c))
                .unwrap_or_else(|| "?".to_string());
            let peer = dst_ip(k.family, &k.daddr)
                .map(|ip| format!("{}:{}", ip, u16::from_be(k.dport)))
                .unwrap_or_else(|| format!("<family={}>", k.family));
            prows.push((
                k.pid_tgid as u32,
                comm,
                peer,
                v.tx.saturating_sub(p.0),
                v.rx.saturating_sub(p.1),
            ));
        }
        if let Err(e) = procnet_core::db::insert_peer_traffic(&mut conn, ts, &prows) {
            eprintln!("[log] 写 peer_traffic 失败: {e}");
        }
        prev_proc.clear();
        for (pid_tgid, v) in &procs {
            prev_proc.insert(*pid_tgid, (v.tx, v.rx));
        }
        prev_peer.clear();
        for (k, v) in &peers {
            prev_peer.insert((k.pid_tgid, *k), (v.tx, v.rx));
        }
        eprintln!(
            "[log] ts={ts} 进程 {}/{} 已入库",
            procs.len(),
            peers.len()
        );
    }
    // 强制把 WAL 合并进主库（避免进程退出时数据留在 -wal 文件）
    if let Err(e) = procnet_core::db::checkpoint(&mut conn) {
        eprintln!("[log] WAL checkpoint 失败: {e}");
    }
    println!("log 结束。查询: procnet query --last 3600");
    Ok(())
}

/// query 模式：从 SQLite 读历史
fn run_query(pid: u32, last: i64, by_peer: bool, top: usize) -> Result<()> {
    let conn = procnet_core::db::open()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let since = now - last;
    if by_peer {
        let rows = procnet_core::db::query_peers(&conn, since, pid, top)?;
        println!(
            "{:<8} {:<16} {:<32} {:>12} {:>12}",
            "PID", "COMM", "PEER", "TX", "RX"
        );
        if rows.is_empty() {
            println!("  (近 {last}s 无数据——先跑 procnet log 采集)");
        }
        for (tgid, comm, peer, tx, rx) in &rows {
            println!(
                "{:<8} {:<16} {:<32} {:>12} {:>12}",
                tgid,
                comm,
                peer,
                fmt_bytes(*tx as u64),
                fmt_bytes(*rx as u64)
            );
        }
    } else {
        let rows = procnet_core::db::query_process(&conn, since, pid)?;
        println!(
            "{:<8} {:<16} {:>12} {:>12} {:>12}",
            "PID", "COMM", "TX", "RX", "TOTAL"
        );
        if rows.is_empty() {
            println!("  (近 {last}s 无数据——先跑 procnet log 采集)");
        }
        for (tgid, comm, tx, rx) in &rows {
            println!(
                "{:<8} {:<16} {:>12} {:>12} {:>12}",
                tgid,
                comm,
                fmt_bytes(*tx as u64),
                fmt_bytes(*rx as u64),
                fmt_bytes((*tx + *rx) as u64)
            );
        }
    }
    Ok(())
}
