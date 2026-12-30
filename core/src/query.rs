use anyhow::Result;

use crate::{db, fmt::fmt_bytes};

pub fn run(args: &[String]) -> Result<()> {
    let mut last: i64 = 3600;
    let mut pid: u32 = 0;
    let mut by_peer = false;
    let mut top: usize = 15;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pid" => {
                pid = args.get(i + 1).and_then(|s| s.parse().ok()).unwrap_or(0);
                i += if args.get(i + 1).is_some() { 2 } else { 1 };
            }
            "--last" => {
                last = args.get(i + 1).and_then(|s| s.parse().ok()).unwrap_or(3600);
                i += if args.get(i + 1).is_some() { 2 } else { 1 };
            }
            "--by" => {
                if let Some(v) = args.get(i + 1) {
                    by_peer = v == "peer";
                    i += 2;
                } else {
                    i += 1; // 孤立的 --by 不吞值，也不死循环
                }
            }
            "--top" => {
                top = args.get(i + 1).and_then(|s| s.parse().ok()).unwrap_or(15);
                i += if args.get(i + 1).is_some() { 2 } else { 1 };
            }
            _ => i += 1,
        }
    }
    run_query(pid, last, by_peer, top)
}

/// query 模式：从 SQLite 读历史
fn run_query(pid: u32, last: i64, by_peer: bool, top: usize) -> Result<()> {
    let conn = db::open_history(by_peer)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let since = now.saturating_sub(last);
    if by_peer {
        let rows = db::query_peers(&conn, since, pid, top, "", "")?;
        println!("{:<8} {:<16} {:<32} {:<5} {:>12} {:>12} HOST", "PID", "COMM", "PEER", "PROTO", "TX", "RX");
        if rows.is_empty() {
            println!("  (近 {last}s 无数据)");
        }
        for row in &rows {
            println!(
                "{:<8} {:<16} {:<32} {:<5} {:>12} {:>12} {}",
                row.pid,
                row.comm,
                row.peer,
                row.protocol.unwrap_or("-"),
                fmt_bytes(row.tx as u64),
                fmt_bytes(row.rx as u64),
                row.host.as_deref().unwrap_or("-")
            );
        }
    } else {
        let rows = db::query_process(&conn, since, pid)?;
        println!(
            "{:<8} {:<16} {:>12} {:>12} {:>12}",
            "PID", "COMM", "TX", "RX", "TOTAL"
        );
        if rows.is_empty() {
            println!("  (近 {last}s 无数据)");
        }
        for (tgid, comm, tx, rx) in &rows {
            println!(
                "{:<8} {:<16} {:>12} {:>12} {:>12}",
                tgid,
                comm,
                fmt_bytes(*tx as u64),
                fmt_bytes(*rx as u64),
                fmt_bytes((i128::from(*tx) + i128::from(*rx)) as u64)
            );
        }
    }
    Ok(())
}
