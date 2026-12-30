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
use procnet_core::command::{config_command, parse_secs};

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
            procnet_core::ipintel::run_asn(&args[1..])
        }
        "whois" => {
            if args.len() < 2 {
                bail!("用法: procnet-mac whois <ip>...");
            }
            procnet_core::ipintel::run_whois(&args[1..])
        }
        "config" => config_command("procnet-mac", &args[1..], test_source),
        "-h" | "--help" | "help" => {
            usage();
            Ok(())
        }
        other => bail!("未知模式: {other}（-h 查看用法）"),
    }
}

fn test_source(source: &str) -> Result<()> {
    let cfg = procnet_core::config::load()?;
    if !procnet_core::config::has_key(&cfg, source) {
        bail!("{source} 未配置 key");
    }
    let ip = "8.8.8.8".to_string();
    let (info, sources) = procnet_core::ipintel::resolve_with_source(std::slice::from_ref(&ip));
    match info.get(&ip) {
        Some(Some(answer)) => {
            let found = sources.get(&ip).map_or("-", String::as_str);
            println!("{source} OK → {} （来源: {found}）", answer.display());
        }
        _ => bail!("{source} 查询 8.8.8.8 失败"),
    }
    Ok(())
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
