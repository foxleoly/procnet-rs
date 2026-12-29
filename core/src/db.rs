//! SQLite 存储层：流量增量（traffic / peer_traffic）+ ASN 缓存（asn_cache）。
//!
//! 库文件放在 dirs::config_dir()/procnet/procnet.db（Linux ~/.config/procnet/，
//! macOS ~/Library/Application Support/procnet/）。WAL 模式，7 天 TTL 自动清理。

use std::path::PathBuf;

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};

use crate::asn::AsnInfo;

/// 配置目录（跨平台：Linux ~/.config/procnet，Mac ~/Library/Application Support/procnet）。
/// 通过 sudo 运行时（root），优先用 $SUDO_USER 的家目录，让数据落在调用者
/// 的 ~/.config/procnet/，避免和 root 的 /root/.config 混淆。
pub fn base_dir() -> Result<PathBuf> {
    let dir = if let Ok(su) = std::env::var("SUDO_USER") {
        // root 下且是 sudo 调用：用调用者的 ~/.config/procnet
        PathBuf::from(format!("/home/{su}")).join(".config").join("procnet")
    } else {
        dirs::config_dir()
            .context("无法定位配置目录（HOME/XDG_CONFIG_HOME 都未设置？）")?
            .join("procnet")
    };
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub fn db_path() -> Result<PathBuf> {
    // 允许显式指定（log 等需要跨用户共享数据时用）
    if let Ok(p) = std::env::var("PROCNET_DB") {
        return Ok(PathBuf::from(p));
    }
    Ok(base_dir()?.join("procnet.db"))
}

pub fn open() -> Result<Connection> {
    let p = db_path()?;
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let conn = Connection::open(&p).with_context(|| format!("打开 {} 失败", p.display()))?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    create_tables(&conn)?;
    Ok(conn)
}

fn create_tables(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS traffic (
            ts        INTEGER NOT NULL,
            tgid      INTEGER NOT NULL,
            comm      TEXT    NOT NULL,
            tx_bytes  INTEGER NOT NULL DEFAULT 0,
            rx_bytes  INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (ts, tgid, comm)
        );
        CREATE INDEX IF NOT EXISTS idx_traffic_ts ON traffic(ts);

        CREATE TABLE IF NOT EXISTS peer_traffic (
            ts        INTEGER NOT NULL,
            tgid      INTEGER NOT NULL,
            comm      TEXT    NOT NULL,
            peer      TEXT    NOT NULL,
            tx_bytes  INTEGER NOT NULL DEFAULT 0,
            rx_bytes  INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (ts, tgid, comm, peer)
        );
        CREATE INDEX IF NOT EXISTS idx_peer_ts ON peer_traffic(ts);

        CREATE TABLE IF NOT EXISTS asn_cache (
            ip        TEXT PRIMARY KEY,
            asn       TEXT,
            org       TEXT,
            cc        TEXT,
            source    TEXT NOT NULL DEFAULT 'ip-api',
            fetched   INTEGER NOT NULL
        );

        -- 通用本地设置（key/value）：API token 等只本机可见的配置都进这里，
        -- 不再走 config.toml
        CREATE TABLE IF NOT EXISTS meta (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        "#,
    )?;
    Ok(())
}

// ---------- meta（通用本地设置） ----------

/// 写一条 meta（key 已存在则覆盖）
pub fn set_meta(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO meta(key, value) VALUES(?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

/// 读一条 meta；没有 → None
pub fn get_meta(conn: &Connection, key: &str) -> Result<Option<String>> {
    Ok(conn
        .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
        .optional()?)
}

/// 删一条 meta
pub fn del_meta(conn: &Connection, key: &str) -> Result<()> {
    conn.execute("DELETE FROM meta WHERE key = ?1", [key])?;
    Ok(())
}

const KEEP_DAYS: i64 = 7;

/// 写入一窗口的每进程流量增量；顺手清理 7 天前的旧数据
pub fn insert_traffic(
    conn: &mut Connection,
    ts: i64,
    rows: &[(u32, String, u64, u64)],
) -> Result<()> {
    let tx = conn.transaction()?;
    for (tgid, comm, tx_bytes, rx_bytes) in rows {
        tx.execute(
            "INSERT INTO traffic (ts, tgid, comm, tx_bytes, rx_bytes) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(ts, tgid, comm) DO UPDATE SET tx_bytes = tx_bytes + excluded.tx_bytes, rx_bytes = rx_bytes + excluded.rx_bytes",
            params![ts, *tgid as i64, comm, *tx_bytes as i64, *rx_bytes as i64],
        )?;
    }
    let cutoff = ts - KEEP_DAYS * 86_400;
    tx.execute("DELETE FROM traffic WHERE ts < ?1", params![cutoff])?;
    tx.execute("DELETE FROM peer_traffic WHERE ts < ?1", params![cutoff])?;
    tx.commit()?;
    Ok(())
}

/// 写入一窗口的每(进程,对端)流量增量
pub fn insert_peer_traffic(
    conn: &mut Connection,
    ts: i64,
    rows: &[(u32, String, String, u64, u64)],
) -> Result<()> {
    let tx = conn.transaction()?;
    for (tgid, comm, peer, tx_bytes, rx_bytes) in rows {
        tx.execute(
            "INSERT INTO peer_traffic (ts, tgid, comm, peer, tx_bytes, rx_bytes) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(ts, tgid, comm, peer) DO UPDATE SET tx_bytes = tx_bytes + excluded.tx_bytes, rx_bytes = rx_bytes + excluded.rx_bytes",
            params![ts, *tgid as i64, comm, peer, *tx_bytes as i64, *rx_bytes as i64],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// 按进程查窗口内累计流量；tgid=0 表示全部
pub fn query_process(
    conn: &Connection,
    since: i64,
    tgid: u32,
) -> Result<Vec<(u32, String, i64, i64)>> {
    let sql = if tgid != 0 {
        "SELECT tgid, comm, SUM(tx_bytes), SUM(rx_bytes) FROM traffic WHERE ts >= ?1 AND tgid = ?2 GROUP BY tgid, comm"
    } else {
        "SELECT tgid, comm, SUM(tx_bytes), SUM(rx_bytes) FROM traffic WHERE ts >= ?1 GROUP BY tgid, comm"
    };
    let mut stmt = conn.prepare(sql)?;
    let mut rows: Vec<(u32, String, i64, i64)> = Vec::new();
    if tgid != 0 {
        for row in stmt.query_map(params![since, tgid as i64], |r| {
            Ok((r.get::<_, i64>(0)? as u32, r.get(1)?, r.get(2)?, r.get(3)?))
        })? {
            rows.push(row?);
        }
    } else {
        for row in stmt.query_map(params![since], |r| {
            Ok((r.get::<_, i64>(0)? as u32, r.get(1)?, r.get(2)?, r.get(3)?))
        })? {
            rows.push(row?);
        }
    }
    rows.sort_by(|a, b| (b.2 + b.3).cmp(&(a.2 + a.3)));
    Ok(rows)
}

/// 按 (进程, 对端) 查窗口内 top N；tgid=0 表示全部进程
pub fn query_peers(
    conn: &Connection,
    since: i64,
    tgid: u32,
    top_n: usize,
) -> Result<Vec<(u32, String, String, i64, i64)>> {
    let sql = if tgid != 0 {
        "SELECT tgid, comm, peer, SUM(tx_bytes), SUM(rx_bytes) FROM peer_traffic WHERE ts >= ?1 AND tgid = ?2 GROUP BY tgid, comm, peer ORDER BY (SUM(tx_bytes)+SUM(rx_bytes)) DESC LIMIT ?3"
    } else {
        "SELECT tgid, comm, peer, SUM(tx_bytes), SUM(rx_bytes) FROM peer_traffic WHERE ts >= ?1 GROUP BY tgid, comm, peer ORDER BY (SUM(tx_bytes)+SUM(rx_bytes)) DESC LIMIT ?2"
    };
    let mut stmt = conn.prepare(sql)?;
    let mut rows: Vec<(u32, String, String, i64, i64)> = Vec::new();
    if tgid != 0 {
        for row in stmt.query_map(params![since, tgid as i64, top_n as i64], |r| {
            Ok((
                r.get::<_, i64>(0)? as u32,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
            ))
        })? {
            rows.push(row?);
        }
    } else {
        for row in stmt.query_map(params![since, top_n as i64], |r| {
            Ok((
                r.get::<_, i64>(0)? as u32,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
            ))
        })? {
            rows.push(row?);
        }
    }
    Ok(rows)
}

/// 强制把 WAL 合并进主库文件（log 退出前调用，确保数据落盘）
pub fn checkpoint(conn: &mut Connection) -> Result<()> {
    conn.pragma_update(None, "wal_checkpoint", "TRUNCATE")?;
    Ok(())
}

/// 统计 ts>=since 的 traffic 行数（log 回读验证用）
pub fn count_traffic_since(conn: &Connection, since: i64) -> Result<i64> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM traffic WHERE ts >= ?1",
        params![since],
        |r| r.get(0),
    )?;
    Ok(n)
}

/// 写回 ASN 缓存（api 成功后调用）
pub fn put_asn(conn: &Connection, ip: &str, info: &AsnInfo, source: &str) -> Result<()> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    conn.execute(
        "INSERT INTO asn_cache (ip, asn, org, cc, source, fetched) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(ip) DO UPDATE SET asn=?2, org=?3, cc=?4, source=?5, fetched=?6",
        params![ip, info.asn, info.org, info.cc, source, now],
    )?;
    Ok(())
}

/// 批量读 ASN 缓存：返回 (ip, 命中信息, 来源, fetched, 是否过期)
pub fn get_asn(
    conn: &Connection,
    ips: &[String],
) -> Result<Vec<(String, Option<AsnInfo>, String, u64, bool)>> {
    if ips.is_empty() {
        return Ok(Vec::new());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    const TTL: i64 = 7 * 86_400;
    let mut stmt =
        conn.prepare("SELECT asn, org, cc, source, fetched FROM asn_cache WHERE ip = ?1")?;
    let mut out = Vec::with_capacity(ips.len());
    for ip in ips {
        let row = stmt
            .query_row(params![ip], |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })
            .ok();
        out.push(match row {
            Some((Some(asn), Some(org), Some(cc), Some(source), fetched)) => {
                let info = AsnInfo { asn, org, cc };
                let stale = now.saturating_sub(fetched as u64) > TTL as u64;
                (ip.clone(), Some(info), source, fetched as u64, stale)
            }
            _ => (ip.clone(), None, String::new(), 0, false),
        });
    }
    Ok(out)
}
