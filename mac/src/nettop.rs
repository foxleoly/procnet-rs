//! macOS 采集后端：解析 nettop 的 CSV 输出（-L 日志模式）。
//!
//! nettop 是 macOS 自带的网络流量工具。本模块跑两次采样（间隔 = 窗口秒数），
//! 按 (进程, 对端) 做差值得到窗口内流量，渲染列与 Linux 版对齐。
//! 非 root 只能看到当前用户进程；全系统数据需 sudo。

use std::{
    collections::HashMap,
    process::Command,
    thread::sleep,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use procnet_core::asn::AsnInfo;

/// 一行解析结果
enum Line {
    /// 进程汇总行：name.pid + 累计字节
    Proc { name: String, pid: u32, bytes_in: u64, bytes_out: u64 },
    /// 连接行：归属进程 + 对端地址 + 累计字节
    Conn { name: String, pid: u32, socket: String, remote: String, bytes_in: u64, bytes_out: u64 },
}

/// 跑 nettop CSV 模式，返回全部输出
fn nettop_csv(args: &[&str]) -> Result<String> {
    let out = Command::new("nettop")
        .args(args)
        .output()
        .context("启动 nettop 失败（本工具仅 macOS；nettop 为系统自带）")?;
    if !out.status.success() {
        bail!("nettop 执行失败: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// "15:19:21.077583" → 当日微秒数（采样分块用）
fn time_us(s: &str) -> Option<u64> {
    let (hms, frac) = s.split_once('.')?;
    let mut it = hms.split(':');
    let h: u64 = it.next()?.parse().ok()?;
    let m: u64 = it.next()?.parse().ok()?;
    let sec: u64 = it.next()?.parse().ok()?;
    let frac_us: u64 = frac.chars().take(6).collect::<String>().parse().unwrap_or(0);
    Some(((h * 3600 + m * 60 + sec) * 1_000_000 + frac_us) % 86_400_000_000)
}

fn parse_u64(s: &str) -> u64 {
    s.trim().parse().unwrap_or(0)
}

/// 解析 nettop CSV 全部行。连接行归属到其前面最近的进程行。
fn parse_lines(csv: &str) -> Vec<(u64, Line)> {
    let mut out = Vec::new();
    let mut last_proc: Option<(String, u32)> = None;
    for line in csv.lines() {
        if line.starts_with("time,") || line.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split(',').collect();
        if f.len() < 6 {
            continue;
        }
        let Some(t) = time_us(f[0]) else { continue };
        let second = f[1].trim();
        if second.contains("<->") {
            // 连接行："tcp4 local<->remote" 或 "udp4 local<->remote"
            let Some((_, ep)) = second.split_once(' ') else { continue };
            let Some((_, remote)) = ep.split_once("<->") else { continue };
            if f[3].trim() == "Listen" || remote.contains('*') {
                continue; // 监听/通配连接无流量意义，跳过
            }
            let (name, pid) = last_proc.clone().unwrap_or_default();
            out.push((
                t,
                Line::Conn {
                    name,
                    pid,
                    socket: second.to_string(),
                    remote: if second.starts_with("tcp6 ") || second.starts_with("udp6 ") {
                        match remote.rsplit_once('.') {
                            Some((ip, port)) if port.parse::<u16>().is_ok() => format!("[{ip}]:{port}"),
                            _ => remote.to_string(),
                        }
                    } else {
                        remote.to_string()
                    },
                    bytes_in: parse_u64(f[4]),
                    bytes_out: parse_u64(f[5]),
                },
            ));
        } else {
            // 进程行："name.pid"（名字可含点，按最后一个点切）
            let Some((name, pidstr)) = second.rsplit_once('.') else { continue };
            let Ok(pid) = pidstr.parse::<u32>() else { continue };
            let name = name.to_string();
            last_proc = Some((name.clone(), pid));
            out.push((
                t,
                Line::Proc {
                    name,
                    pid,
                    bytes_in: parse_u64(f[4]),
                    bytes_out: parse_u64(f[5]),
                },
            ));
        }
    }
    out
}

/// 按时间间隔分块（同采样内抖动 <10ms，采样间隔 ≥1s；阈值 500ms）
fn split_samples(lines: Vec<(u64, Line)>) -> Vec<Vec<Line>> {
    let mut groups: Vec<Vec<Line>> = Vec::new();
    let mut prev: Option<u64> = None;
    for (t, l) in lines {
        let new_group = match prev {
            None => true,
            Some(p) => p.saturating_sub(t).max(t.saturating_sub(p)) > 500_000,
        };
        if new_group || groups.is_empty() {
            groups.push(Vec::new());
        }
        groups.last_mut().unwrap().push(l);
        prev = Some(t);
    }
    groups
}

/// 取首尾采样的进程级差值：(pid, 进程名, TX, RX)
fn snap_delta(csv: &str) -> Result<Vec<(u32, String, u64, u64)>> {
    let samples = split_samples(parse_lines(csv));
    if samples.len() < 2 {
        bail!("nettop 采样不足（{} 组），稍后再试", samples.len());
    }
    let first = &samples[0];
    let last = &samples[samples.len() - 1];
    let mut base: HashMap<(String, u32), (u64, u64)> = HashMap::new();
    for l in first {
        if let Line::Proc { name, pid, bytes_in, bytes_out } = l {
            base.insert((name.clone(), *pid), (*bytes_in, *bytes_out));
        }
    }
    let mut rows: Vec<(u32, String, u64, u64)> = Vec::new();
    for l in last {
        if let Line::Proc { name, pid, bytes_in, bytes_out } = l {
            let b = base.get(&(name.clone(), *pid)).copied().unwrap_or((0, 0));
            rows.push((
                *pid,
                name.clone(),
                bytes_out.saturating_sub(b.1),
                bytes_in.saturating_sub(b.0),
            ));
        }
    }
    rows.sort_by_key(|(_, _, tx, rx)| std::cmp::Reverse(tx.saturating_add(*rx)));
    Ok(rows)
}

fn print_snap_rows(rows: &[(u32, String, u64, u64)]) {
    use procnet_core::fmt::fmt_bytes;
    println!("{:<8} {:<16} {:>10} {:>10}", "PID", "COMM", "TX", "RX");
    if rows.is_empty() {
        println!("  (无)");
        return;
    }
    for (pid, name, tx, rx) in rows {
        let n: String = name.chars().take(16).collect();
        println!(
            "{:<8} {:<16} {:>10} {:>10}",
            pid,
            n,
            fmt_bytes(*tx),
            fmt_bytes(*rx)
        );
    }
}

pub fn run_snap(secs: usize) -> Result<()> {
    let csv = nettop_csv(&["-L", "2", "-s", &secs.to_string(), "-x", "-P", "-n"])?;
    let rows = snap_delta(&csv)?;
    print_snap_rows(&rows);
    println!();
    println!("# macOS 后端: nettop 无 CONNS 列；非 root 仅见当前用户进程");
    Ok(())
}

pub fn run_watch() -> Result<()> {
    println!("watch 模式: 每 2 秒显示增量（Ctrl-C 退出；非 root 仅见当前用户进程）");
    loop {
        sleep(Duration::from_secs(1));
        let csv = match nettop_csv(&["-L", "2", "-s", "1", "-x", "-P", "-n"]) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("nettop: {e}");
                sleep(Duration::from_secs(2));
                continue;
            }
        };
        let rows = snap_delta(&csv).unwrap_or_default();
        print_snap_rows(&rows);
    }
}

type PeerDeltas = HashMap<(u32, String, &'static str), (String, u64, u64)>;

fn peer_deltas(csv: &str) -> Result<PeerDeltas> {
    let samples = split_samples(parse_lines(csv));
    if samples.len() < 2 {
        bail!("nettop 采样不足（{} 组），稍后再试", samples.len());
    }
    let first = &samples[0];
    let last = &samples[samples.len() - 1];
    let mut base: HashMap<(u32, String), (u64, u64)> = HashMap::new();
    for l in first {
        if let Line::Conn { pid, socket, bytes_in, bytes_out, .. } = l {
            base.insert((*pid, socket.clone()), (*bytes_in, *bytes_out));
        }
    }
    // 按 (pid, remote) 聚合差值
    let mut agg = PeerDeltas::new();
    for l in last {
        if let Line::Conn { name, pid, socket, remote, bytes_in, bytes_out } = l {
            let b = base.get(&(*pid, socket.clone())).copied().unwrap_or((0, 0));
            let protocol = if socket.starts_with("tcp") { "TCP" } else if socket.starts_with("udp") { "UDP" } else { "" };
            let e = agg
                .entry((*pid, remote.clone(), protocol))
                .or_insert_with(|| (name.clone(), 0, 0));
            e.1 = e.1.saturating_add(bytes_out.saturating_sub(b.1));
            e.2 = e.2.saturating_add(bytes_in.saturating_sub(b.0));
        }
    }
    Ok(agg)
}

pub fn collect() {
    loop {
        if let Err(error) = collect_samples() {
            eprintln!("采集失败: {error:#}");
            sleep(Duration::from_secs(2));
        }
    }
}

fn collect_samples() -> Result<()> {
    use procnet_core::db::{self, PeerSample};
    let mut conn = db::open()?;
    loop {
        let csv = nettop_csv(&["-L", "2", "-s", "2", "-x", "-n"])?;
        let traffic = snap_delta(&csv)?;
        let peers: Vec<_> = peer_deltas(&csv)?
            .into_iter()
            .filter(|(_, (_, tx, rx))| *tx != 0 || *rx != 0)
            .map(|((pid, peer, protocol), (comm, tx, rx))| PeerSample {
                pid, comm, peer, protocol, tx, rx, destination: None,
            })
            .collect();
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs() as i64;
        db::insert_traffic(&mut conn, ts, &traffic)?;
        db::insert_peer_traffic(&mut conn, ts, &peers)?;
    }
}

pub fn run_peers(secs: usize) -> Result<()> {
    let csv = nettop_csv(&["-L", "2", "-s", &secs.to_string(), "-x", "-n"])?;
    let agg = peer_deltas(&csv)?;
    // 收集公网 IP 查 ASN
    let mut ips: Vec<String> = Vec::new();
    for (_, remote, _) in agg.keys() {
        let ip = ip_of(remote);
        if !procnet_core::fmt::is_private(&ip) && !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    let asn_map: HashMap<String, Option<AsnInfo>> = procnet_core::ipintel::resolve(&ips);

    use procnet_core::fmt::fmt_bytes;
    println!(
        "{:<8} {:<16} {:<40} {:>10} {:>10} {:<38}",
        "PID", "COMM", "DST", "TX", "RX", "ASN/归属"
    );
    let mut rows: Vec<_> = agg.into_iter().collect();
    rows.sort_by_key(|(_, (_, tx, rx))| std::cmp::Reverse(tx.saturating_add(*rx)));
    for ((pid, remote, _), (name, tx, rx)) in &rows {
        let n: String = name.chars().take(16).collect();
        let ip = ip_of(remote);
        let cell = if procnet_core::fmt::is_private(&ip) {
            "内网/保留".to_string()
        } else {
            match asn_map.get(&ip) {
                Some(Some(info)) => info.display(),
                _ => "-".to_string(),
            }
        };
        let cell: String = cell.chars().take(36).collect();
        println!(
            "{:<8} {:<16} {:<40} {:>10} {:>10} {:<38}",
            pid,
            n,
            remote,
            fmt_bytes(*tx),
            fmt_bytes(*rx),
            cell
        );
    }
    if rows.is_empty() {
        println!("  (无)");
    }
    if !ips.is_empty() {
        println!();
        println!("# IP 归属数据: ip-api.com（私网地址不查询）");
    }
    Ok(())
}

/// "1.2.3.4:80" / "[::1]:443" / "240e::1:443" → IP 部分
fn ip_of(remote: &str) -> String {
    let ip = remote
        .rsplit_once(':')
        .map(|(i, _)| i)
        .unwrap_or(remote)
        .trim();
    ip.trim_start_matches('[').trim_end_matches(']').to_string()
}
