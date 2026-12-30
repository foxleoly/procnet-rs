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

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(|s| s.as_str()).unwrap_or("snap");
    match mode {
        "--version" | "-V" => {
            println!("procnet-mac {}", procnet_core::VERSION);
            Ok(())
        }
        "update" => procnet_core::update::run("procnet-mac", &args[1..]),
        "snap" => nettop::run_snap(parse_secs(args.get(1), 5)?),
        "peers" => nettop::run_peers(parse_secs(args.get(1), 5)?),
        "watch" => nettop::run_watch(),
        "query" => procnet_core::query::run(&args[1..]),
        "token" => procnet_core::api::token_cmd(&args[1..]),
        "collect" => {
            std::thread::spawn(nettop::collect);
            procnet_core::api::serve(&args[1..])
        }
        "daemon" => {
            let action = match args.get(1).map(String::as_str) {
                Some("install") => {
                    #[cfg(target_os = "macos")]
                    if procnet_core::config::api_token()?.is_none() {
                        procnet_core::config::set_api_token(&procnet_core::api::gen_token()?)?;
                    }
                    procnet_core::daemon::Action::Install
                }
                Some("uninstall") => procnet_core::daemon::Action::Uninstall,
                Some("status") => procnet_core::daemon::Action::Status,
                _ => bail!("用法: procnet-mac daemon <install|uninstall|status>"),
            };
            procnet_core::daemon::run(action)
        }
        "asn" => {
            if args.len() < 2 {
                bail!("用法: procnet-mac asn <ip>...");
            }
            run_asn(&args[1..])
        }
        "whois" => {
            if args.len() < 2 {
                bail!("用法: procnet-mac whois <ip>...");
            }
            run_whois(&args[1..])
        }
        "config" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("list");
            match sub {
                "set" => {
                    if args.len() < 4 {
                        bail!("用法: procnet-mac config set <源> <key>");
                    }
                    procnet_core::config::set(&args[2], &args[3])?;
                    println!("已写入: {}={}", args[2], procnet_core::config::mask(&args[3]));
                }
                "rm" => {
                    if args.len() < 3 {
                        bail!("用法: procnet-mac config rm <源>");
                    }
                    procnet_core::config::rm(&args[2])?;
                    println!("已删除: {}", args[2]);
                }
                "list" => {
                    let cfg = procnet_core::config::load()?;
                    let d = procnet_core::config::describe(&cfg);
                    if d.is_empty() {
                        println!("（未配置任何源的 key）");
                    } else {
                        for (s, k) in d {
                            println!("{:<10} {}", s, k.unwrap_or_default());
                        }
                    }
                }
                "test" => {
                    if args.len() < 3 {
                        bail!("用法: procnet-mac config test <源>");
                    }
                    let cfg = procnet_core::config::load()?;
                    if !procnet_core::config::has_key(&cfg, &args[2]) {
                        bail!("{} 未配置 key", args[2]);
                    }
                    let ip = "8.8.8.8".to_string();
                    let (m, s) = procnet_core::ipintel::resolve_with_source(std::slice::from_ref(&ip));
                    match m.get(&ip) {
                        Some(Some(info)) => println!("{} OK → {} （来源: {}）", args[2], info.display(), s.get(&ip).unwrap_or(&"-".into())),
                        _ => bail!("{} 查询 8.8.8.8 失败", args[2]),
                    }
                }
                other => bail!("config 子命令: set/rm/list/test（得到: {other}）"),
            }
            Ok(())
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
    println!("  procnet-mac query [--pid N] [--last N] [--by peer|total] [--top N]");
    println!("  procnet-mac daemon <install|uninstall|status>  安装/管理 LaunchAgent");
    println!("  procnet-mac update [--check]   从 GitHub Release 升级，或仅检查新版本");
    println!("  procnet-mac --version         显示当前版本");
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

fn run_whois(ips: &[String]) -> Result<()> {
    use procnet_core::fmt::is_private;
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
        if is_private(&norm) {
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
