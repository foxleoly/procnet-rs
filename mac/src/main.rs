//! procnet-mac — macOS 后端：nettop 解析采集，复用 core 的格式化/ASN 逻辑。
//!
//! 模式与 Linux 版对齐：
//!   procnet-mac snap [秒]    每进程累计统计（nettop 采样差值）
//!   procnet-mac peers [秒]   每进程 × 对端 + ASN 归属
//!   procnet-mac watch        周期增量刷新
//!   procnet-mac asn <ip>...  单次 IP→ASN 查询（纯 core 逻辑，全平台可用）
//!
//! nettop 是 macOS 自带工具（/usr/bin/nettop），无需安装额外依赖、无需 root
//! （非 root 只能看到本用户进程；要全系统数据需 sudo）。

mod nettop;

use anyhow::{Result, bail};
use procnet_core::asn::AsnInfo;
use std::collections::HashMap;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(|s| s.as_str()).unwrap_or("snap");
    match mode {
        "snap" => nettop::run_snap(parse_secs(args.get(1), 5)?),
        "peers" => nettop::run_peers(parse_secs(args.get(1), 5)?),
        "watch" => nettop::run_watch(),
        "asn" => {
            if args.len() < 2 {
                bail!("用法: procnet-mac asn <ip>...");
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
    println!("procnet-mac — macOS 版按进程 × 对端流量统计（nettop 采集 + ip-api.com ASN）");
    println!();
    println!("用法:");
    println!("  procnet-mac snap [秒]    每进程累计统计（默认 5 秒）");
    println!("  procnet-mac peers [秒]   每进程 × 对端 + ASN 归属（默认 5 秒）");
    println!("  procnet-mac watch        周期增量刷新（Ctrl-C 退出）");
    println!("  procnet-mac asn <ip>...  单次 IP→ASN 查询");
    println!();
    println!("提示: 非 root 只能看到本用户进程；全系统数据用 sudo。");
}

/// asn 模式：与 Linux 版同一套 core 逻辑
fn run_asn(ips: &[String]) -> Result<()> {
    let mut results: Vec<(String, String)> = Vec::new();
    let mut public: Vec<String> = Vec::new();
    for ip in ips {
        let t = ip.trim().to_lowercase();
        if t == "0.0.0.0" || t == "::" {
            results.push((ip.clone(), "未连接".to_string()));
            continue;
        }
        let norm = if let Some(v4) = t.strip_prefix("::ffff:") {
            if !v4.contains(':') {
                v4.to_string()
            } else {
                t.clone()
            }
        } else {
            t.clone()
        };
        if procnet_core::fmt::is_private(&norm) {
            results.push((ip.clone(), "内网/保留".to_string()));
            continue;
        }
        public.push(norm);
    }
    let asn_map: HashMap<String, Option<AsnInfo>> = procnet_core::asn::resolve_batch(&public);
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
