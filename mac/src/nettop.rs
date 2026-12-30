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

const DAY_US: u64 = 86_400_000_000;

/// "15:19:21.077583" → 当日微秒数（采样分块用）
fn time_us(s: &str) -> Option<u64> {
    let (hms, frac) = s.split_once('.')?;
    let mut it = hms.split(':');
    let h: u64 = it.next()?.parse().ok()?;
    let m: u64 = it.next()?.parse().ok()?;
    let sec: u64 = it.next()?.parse().ok()?;
    if h >= 24 || m >= 60 || sec >= 60 || it.next().is_some() {
        return None;
    }
    let end = frac.char_indices().nth(6).map_or(frac.len(), |(offset, _)| offset);
    let frac_us: u64 = frac[..end].parse().unwrap_or(0);
    Some((h * 3600 + m * 60 + sec) * 1_000_000 + frac_us)
}

fn parse_u64(s: &str) -> u64 {
    s.trim().parse().unwrap_or(0)
}

/// 解析 nettop CSV 全部行。连接行归属到其前面最近的进程行。
fn parse_lines(csv: &str) -> impl Iterator<Item = (u64, Line)> + '_ {
    let mut last_proc: Option<(&str, u32)> = None;
    csv.lines().filter_map(move |line| {
        let mut fields = line.split(',');
        let [Some(timestamp), Some(second), _, Some(state), Some(rx), Some(tx)] =
            std::array::from_fn(|_| fields.next()) else { return None };
        let t = time_us(timestamp)?;
        let second = second.trim();
        if second.contains("<->") {
            // 连接行："tcp4 local<->remote" 或 "udp4 local<->remote"
            let (_, ep) = second.split_once(' ')?;
            let (_, remote) = ep.split_once("<->")?;
            if state.trim() == "Listen" || remote.contains('*') {
                return None;
            }
            let (name, pid) = last_proc.unwrap_or_default();
            Some((
                t,
                Line::Conn {
                    name: name.to_owned(),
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
                    bytes_in: parse_u64(rx),
                    bytes_out: parse_u64(tx),
                },
            ))
        } else {
            // A process name can contain dots, so split at its final dot.
            let (name, pid) = second.rsplit_once('.')?;
            let pid = pid.parse::<u32>().ok()?;
            last_proc = Some((name, pid));
            Some((
                t,
                Line::Proc {
                    name: name.to_owned(),
                    pid,
                    bytes_in: parse_u64(rx),
                    bytes_out: parse_u64(tx),
                },
            ))
        }
    })
}

/// 按时间间隔分块（同采样内抖动 <10ms，采样间隔 ≥1s；阈值 500ms）
fn sample_window(csv: &str) -> Result<(Vec<Line>, Vec<Line>)> {
    let mut first = None;
    let mut last = Vec::new();
    let mut prev: Option<u64> = None;
    for (timestamp, line) in parse_lines(csv) {
        if prev.is_some_and(|previous| {
            let distance = previous.abs_diff(timestamp);
            distance.min(DAY_US - distance) > 500_000
        }) {
            first.get_or_insert_with(|| std::mem::take(&mut last));
            last.clear();
        }
        last.push(line);
        prev = Some(timestamp);
    }
    let Some(first) = first else {
        bail!("nettop 采样不足（{} 组），稍后再试", usize::from(!last.is_empty()));
    };
    Ok((first, last))
}

fn snap_delta(csv: &str) -> Result<Vec<(u32, String, u64, u64)>> {
    let (first, last) = sample_window(csv)?;
    Ok(process_deltas(&first, &last))
}

/// 取首尾采样的进程级差值：(pid, 进程名, TX, RX)
fn process_deltas(first: &[Line], last: &[Line]) -> Vec<(u32, String, u64, u64)> {
    let mut base = HashMap::new();
    for l in first {
        if let Line::Proc { name, pid, bytes_in, bytes_out } = l {
            base.insert((name.as_str(), *pid), (*bytes_in, *bytes_out));
        }
    }
    let mut rows: Vec<(u32, String, u64, u64)> = Vec::new();
    for l in last {
        if let Line::Proc { name, pid, bytes_in, bytes_out } = l {
            let b = base.get(&(name.as_str(), *pid)).copied().unwrap_or((0, 0));
            rows.push((
                *pid,
                name.clone(),
                bytes_out.saturating_sub(b.1),
                bytes_in.saturating_sub(b.0),
            ));
        }
    }
    rows.sort_by_key(|(_, _, tx, rx)| std::cmp::Reverse(tx.saturating_add(*rx)));
    rows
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

fn peer_deltas(first: &[Line], last: &[Line]) -> PeerDeltas {
    let mut base = HashMap::new();
    for l in first {
        if let Line::Conn { pid, socket, bytes_in, bytes_out, .. } = l {
            base.insert((*pid, socket.as_str()), (*bytes_in, *bytes_out));
        }
    }
    // 按 (pid, remote) 聚合差值
    let mut agg = PeerDeltas::new();
    for l in last {
        if let Line::Conn { name, pid, socket, remote, bytes_in, bytes_out } = l {
            let b = base.get(&(*pid, socket.as_str())).copied().unwrap_or((0, 0));
            let protocol = if socket.starts_with("tcp") { "TCP" } else if socket.starts_with("udp") { "UDP" } else { "" };
            let e = agg
                .entry((*pid, remote.clone(), protocol))
                .or_insert_with(|| (name.clone(), 0, 0));
            e.1 = e.1.saturating_add(bytes_out.saturating_sub(b.1));
            e.2 = e.2.saturating_add(bytes_in.saturating_sub(b.0));
        }
    }
    agg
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
    use procnet_core::{db::PeerSample, spool::SampleQueue};
    let mut queue = SampleQueue::open()?;
    loop {
        let csv = nettop_csv(&["-L", "2", "-s", "2", "-x", "-n"])?;
        let (first, last) = sample_window(&csv)?;
        let traffic = process_deltas(&first, &last);
        let peers: Vec<_> = peer_deltas(&first, &last)
            .into_iter()
            .filter(|(_, (_, tx, rx))| *tx != 0 || *rx != 0)
            .map(|((pid, peer, protocol), (comm, tx, rx))| PeerSample {
                pid, comm, peer, protocol, tx, rx, destination: None,
            })
            .collect();
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs() as i64;
        queue.enqueue(ts, &traffic, &peers)?;
    }
}

pub fn run_peers(secs: usize) -> Result<()> {
    let csv = nettop_csv(&["-L", "2", "-s", &secs.to_string(), "-x", "-n"])?;
    let (first, last) = sample_window(&csv)?;
    let agg = peer_deltas(&first, &last);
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

#[cfg(test)]
mod tests {
    use super::{ip_of, peer_deltas, sample_window, snap_delta, time_us};
    use std::collections::HashMap;

    #[test]
    fn middle_snapshots_do_not_change_first_to_last_deltas() -> anyhow::Result<()> {
        for middle_count in 0..=8 {
            let mut csv = String::from("12:00:00.000000,client.42,,,100,200\n");
            for second in 1..=middle_count {
                use std::fmt::Write as _;
                writeln!(csv, "12:00:{second:02}.000000,client.42,,,800,900")?;
            }
            csv.push_str("12:00:10.000000,client.42,,,110,220\n");
            assert_eq!(snap_delta(&csv)?, [(42, "client".into(), 20, 10)]);
        }
        assert!(snap_delta("").is_err());
        assert!(snap_delta("12:00:00.000000,client.42,,,100,200\n").is_err());
        Ok(())
    }

    #[test]
    fn midnight_does_not_split_rows_in_the_same_sample() -> anyhow::Result<()> {
        let csv = concat!(
            "23:59:58.000000,client.42,,,100,200\n",
            "23:59:59.999000,client.42,,,110,230\n",
            "00:00:00.001000,other.43,,,20,11\n",
        );
        let rows = snap_delta(csv)?;
        assert_eq!(rows.len(), 2);
        assert!(rows.contains(&(42, "client".into(), 30, 10)));
        assert!(rows.contains(&(43, "other".into(), 11, 20)));
        for time in ["24:00:00.000000", "01:60:00.000000", "00:00:9223372036854775807.000000"] {
            assert_eq!(time_us(time), None);
        }
        Ok(())
    }

    #[test]
    fn peer_deltas_keep_tcp_and_udp_distinct_for_the_same_peer() {
        for (family, local, remote, peer, ip) in [
            (4, "192.0.2.5:51000", "198.51.100.8:443", "198.51.100.8:443", "198.51.100.8"),
            (6, "2001:db8::5.51000", "2001:db8::8.443", "[2001:db8::8]:443", "2001:db8::8"),
        ] {
            let csv = format!(
                "time,command,interface,state,bytes_in,bytes_out\n\
                 12:00:00.000000,com.example.sync.42,,,900,400\n\
                 12:00:00.001000,tcp{family} {local}<->{remote},en0,Established,100,20\n\
                 12:00:00.002000,udp{family} {local}<->{remote},en0,,800,380\n\
                 12:00:01.000000,com.example.sync.42,,,918,431\n\
                 12:00:01.001000,udp{family} {local}<->{remote},en0,,811,398\n\
                 12:00:01.002000,tcp{family} {local}<->{remote},en0,Established,107,33\n"
            );

            let (first, last) = sample_window(&csv).unwrap();
            assert_eq!(
                peer_deltas(&first, &last),
                HashMap::from([
                    ((42, peer.to_owned(), "TCP"), ("com.example.sync".to_owned(), 13, 7)),
                    ((42, peer.to_owned(), "UDP"), ("com.example.sync".to_owned(), 18, 11)),
                ])
            );
            assert_eq!(ip_of(peer), ip);
            assert_eq!(snap_delta(&csv).unwrap(), vec![(42, "com.example.sync".to_owned(), 31, 18)]);
        }
    }

    #[test]
    fn first_and_last_snapshots_clamp_resets_before_aggregating_concurrent_sockets() {
        let csv = "time,command,interface,state,bytes_in,bytes_out\n\
                   12:00:00.000000,com.example.sync.42,,,300,100\n\
                   12:00:00.001000,tcp6 2001:db8::5.51000<->2001:db8::8.443,en0,Established,100,20\n\
                   12:00:00.002000,tcp6 2001:db8::5.51001<->2001:db8::8.443,en0,Established,200,80\n\
                   12:00:01.000000,com.example.sync.42,,,303,109\n\
                   12:00:01.001000,tcp6 2001:db8::5.51000<->2001:db8::8.443,en0,Established,101,23\n\
                   12:00:01.002000,tcp6 2001:db8::5.51001<->2001:db8::8.443,en0,Established,202,86\n\
                   12:00:02.000000,com.example.sync.42,,,218,129\n\
                   12:00:02.001000,tcp6 2001:db8::5.51001<->2001:db8::8.443,en0,Established,212,96\n\
                   12:00:02.002000,tcp6 2001:db8::5.51000<->2001:db8::8.443,en0,Established,6,33\n";

        assert_eq!(snap_delta(csv).unwrap(), vec![(42, "com.example.sync".to_owned(), 29, 0)]);
        let (first, last) = sample_window(csv).unwrap();
        assert_eq!(
            peer_deltas(&first, &last),
            HashMap::from([(
                (42, "[2001:db8::8]:443".to_owned(), "TCP"),
                ("com.example.sync".to_owned(), 29, 12),
            )])
        );
    }
}
