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
    #[cfg(unix)]
    if let Some((home, uid, gid)) = sudo_account()? {
        let config = if cfg!(target_os = "macos") {
            home.join("Library/Application Support")
        } else {
            home.join(".config")
        };
        let dir = config.join("procnet");
        ensure_private_dir(&config, uid, gid, 0o755)?;
        ensure_private_dir(&dir, uid, gid, 0o700)?;
        return Ok(dir);
    }
    let dir = dirs::config_dir()
        .context("无法定位配置目录（HOME/XDG_CONFIG_HOME 都未设置？）")?
        .join("procnet");
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[cfg(unix)]
pub(crate) fn sudo_account() -> Result<Option<(PathBuf, u32, u32)>> {
    use std::ffi::{CStr, CString};
    use std::os::unix::ffi::OsStrExt;

    let Some(user) = std::env::var_os("SUDO_USER").filter(|_| unsafe { libc::geteuid() } == 0) else {
        return Ok(None);
    };
    let name = CString::new(user.as_bytes())?;
    let mut buffer = vec![0; 4096];
    loop {
        let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut found = std::ptr::null_mut();
        let status = unsafe {
            libc::getpwnam_r(name.as_ptr(), entry.as_mut_ptr(), buffer.as_mut_ptr(), buffer.len(), &mut found)
        };
        if status == libc::ERANGE {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if status != 0 {
            return Err(std::io::Error::from_raw_os_error(status).into());
        }
        anyhow::ensure!(!found.is_null(), "找不到 sudo 调用者 {user:?}");
        let entry = unsafe { entry.assume_init() };
        let home = unsafe { CStr::from_ptr(entry.pw_dir) }.to_bytes();
        return Ok(Some((std::ffi::OsStr::from_bytes(home).into(), entry.pw_uid, entry.pw_gid)));
    }
}

#[cfg(unix)]
fn ensure_private_dir(path: &std::path::Path, uid: u32, gid: u32, mode: u32) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    match std::fs::DirBuilder::new().mode(mode).create(path) {
        Ok(()) => {},
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {},
        Err(err) => return Err(err.into()),
    }
    let file = std::fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(path)?;
    chown_root_file(&file, uid, gid)
}

#[cfg(unix)]
pub(crate) fn chown_root_file(file: &std::fs::File, uid: u32, gid: u32) -> Result<()> {
    use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
    let metadata = file.metadata()?;
    if metadata.uid() == 0 && (metadata.uid(), metadata.gid()) != (uid, gid)
        && unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

pub fn db_path() -> Result<PathBuf> {
    // 允许显式指定数据目录或分开存放不同采集任务的数据库。
    if let Some(p) = std::env::var_os("PROCNET_DB") {
        return Ok(PathBuf::from(p));
    }
    Ok(base_dir()?.join("procnet.db"))
}

pub fn open() -> Result<Connection> {
    let p = db_path()?;
    if let Some(dir) = p.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    #[cfg(unix)]
    if p != std::path::Path::new(":memory:") {
        secure_db_files(&p)?;
    }
    // SQLite's Unix VFS inherits the main file's owner for new WAL, SHM and
    // rollback journals when running as root. Set ownership before opening.
    let conn = Connection::open(&p).with_context(|| format!("打开 {} 失败", p.display()))?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    create_tables(&conn)?;
    Ok(conn)
}

/// Sync each committed sample to local storage, including on a WAL database.
pub(crate) fn open_collector() -> Result<Connection> {
    let conn = open()?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    #[cfg(target_os = "macos")]
    conn.pragma_update(None, "fullfsync", true)?;
    Ok(conn)
}

/// Open an initialized database for queries without running schema or journal setup.
pub fn open_read_only() -> Result<Connection> {
    let p = db_path()?;
    let conn = Connection::open_with_flags(&p, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("打开 {} 失败", p.display()))?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(conn)
}

#[cfg(unix)]
fn secure_db_files(path: &std::path::Path) -> Result<()> {
    use std::fs::{File, OpenOptions, Permissions};
    use std::io::ErrorKind;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let default_db = std::env::var_os("PROCNET_DB").is_none();
    let owner = if default_db {
        sudo_account()?.map(|(_, uid, gid)| (uid, gid))
    } else {
        None
    };
    let secure = |file: &File, mode| -> Result<()> {
        let metadata = file.metadata()?;
        if metadata.mode() & 0o777 != mode {
            file.set_permissions(Permissions::from_mode(mode))?;
        }
        if let Some((uid, gid)) = owner {
            chown_root_file(file, uid, gid)?;
        }
        Ok(())
    };
    if default_db {
        let dir = path.parent().context("SQLite 配置目录缺失")?;
        let file = OpenOptions::new().read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(dir)?;
        secure(&file, 0o700)?;
    }
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        // Avoid opening and closing another descriptor on a live SQLite inode.
        // POSIX advisory locks belong to the process and would be released.
        match std::fs::symlink_metadata(&name) {
            Ok(metadata) => {
                anyhow::ensure!(metadata.is_file() && metadata.nlink() == 1, "SQLite 路径必须是独立的普通文件");
                if metadata.mode() & 0o777 == 0o600
                    && !owner.is_some_and(|(uid, gid)| metadata.uid() == 0 && (metadata.uid(), metadata.gid()) != (uid, gid))
                {
                    continue;
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound && !suffix.is_empty() => continue,
            Err(err) if err.kind() == ErrorKind::NotFound => {},
            Err(err) => return Err(err.into()),
        }
        let file = match OpenOptions::new().read(true).write(suffix.is_empty())
            .create(suffix.is_empty()).mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&name)
        {
            Ok(file) => file,
            Err(err) if !suffix.is_empty() && err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(err).with_context(|| format!("打开 {} 失败", std::path::Path::new(&name).display())),
        };
        let metadata = file.metadata()?;
        anyhow::ensure!(metadata.is_file() && metadata.nlink() == 1, "SQLite 路径必须是独立的普通文件");
        secure(&file, 0o600)?;
    }
    Ok(())
}

pub(crate) fn create_tables(conn: &Connection) -> Result<()> {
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

        CREATE TABLE IF NOT EXISTS peer_destination_traffic (
            ts        INTEGER NOT NULL,
            tgid      INTEGER NOT NULL,
            comm      TEXT    NOT NULL,
            peer      TEXT    NOT NULL,
            host      TEXT    NOT NULL,
            source    TEXT    NOT NULL,
            tx_bytes  INTEGER NOT NULL,
            rx_bytes  INTEGER NOT NULL,
            PRIMARY KEY (ts, tgid, comm, peer, host, source)
        );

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

pub(crate) const COMMITTED_BATCH: &str = "collector_committed_batch_v1";

pub(crate) fn write_sample<S: AsRef<str>>(
    conn: &mut Connection,
    id: &str,
    ts: i64,
    traffic: &[(u32, String, u64, u64)],
    peers: &[PeerSample<S>],
) -> Result<()> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if get_meta(&tx, COMMITTED_BATCH)?.as_deref() == Some(id) {
        return Ok(());
    }
    let mut stmt = tx.prepare_cached(
            "INSERT INTO traffic (ts, tgid, comm, tx_bytes, rx_bytes) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(ts, tgid, comm) DO UPDATE SET tx_bytes = tx_bytes + excluded.tx_bytes, rx_bytes = rx_bytes + excluded.rx_bytes",
    )?;
    for (tgid, comm, tx_bytes, rx_bytes) in traffic {
        stmt.execute(params![ts, *tgid as i64, comm, *tx_bytes as i64, *rx_bytes as i64])?;
    }
    drop(stmt);
    insert_peer_traffic(&tx, ts, peers)?;
    let cutoff = ts - KEEP_DAYS * 86_400;
    tx.execute("DELETE FROM traffic WHERE ts < ?1", params![cutoff])?;
    tx.execute("DELETE FROM peer_traffic WHERE ts < ?1", params![cutoff])?;
    tx.execute("DELETE FROM peer_destination_traffic WHERE ts < ?1", params![cutoff])?;
    set_meta(&tx, COMMITTED_BATCH, id)?;
    tx.commit()?;
    Ok(())
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct PeerSample<S> {
    pub protocol: S,
    pub pid: u32,
    pub comm: String,
    pub peer: String,
    pub tx: u64,
    pub rx: u64,
    pub destination: Option<(S, S)>,
}

fn insert_peer_traffic<S: AsRef<str>>(
    tx: &rusqlite::Transaction<'_>, ts: i64, rows: &[PeerSample<S>],
) -> rusqlite::Result<()> {
    {
        let mut totals = tx.prepare_cached(
            "INSERT INTO peer_traffic (ts, tgid, comm, peer, tx_bytes, rx_bytes) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(ts, tgid, comm, peer) DO UPDATE SET tx_bytes = tx_bytes + excluded.tx_bytes, rx_bytes = rx_bytes + excluded.rx_bytes",
        )?;
        let mut attributed = tx.prepare_cached(
            "INSERT INTO peer_destination_traffic (ts, tgid, comm, peer, host, source, tx_bytes, rx_bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(ts, tgid, comm, peer, host, source) DO UPDATE SET tx_bytes = tx_bytes + excluded.tx_bytes, rx_bytes = rx_bytes + excluded.rx_bytes",
        )?;
        for row in rows {
            let values = (row.pid as i64, row.tx as i64, row.rx as i64);
            // Keep the transport in the stored peer key so legacy rows remain readable.
            let tagged;
            let protocol = row.protocol.as_ref();
            let peer = if protocol.is_empty() {
                row.peer.as_str()
            } else {
                tagged = format!("{}/{protocol}", row.peer);
                &tagged
            };
            totals.execute(params![ts, values.0, row.comm, peer, values.1, values.2])?;
            if let Some((host, source)) = &row.destination {
                attributed.execute(params![ts, values.0, row.comm, peer, host.as_ref(), source.as_ref(), values.1, values.2])?;
            }
        }
    }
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

pub(crate) fn query_peer_ips(conn: &Connection, since: i64) -> Result<Vec<(std::net::IpAddr, i64)>> {
    let mut stmt = conn.prepare_cached(
        "SELECT peer, SUM(tx_bytes + rx_bytes) FROM peer_traffic WHERE ts >= ?1 GROUP BY peer",
    )?;
    let mut rows = stmt.query([since])?;
    let mut totals = std::collections::HashMap::new();
    while let Some(row) = rows.next()? {
        let peer = row.get_ref(0)?.as_str()?;
        if let Some((ip, _)) = crate::fmt::peer_address(peer_transport(peer).0) {
            *totals.entry(ip).or_insert(0) += row.get::<_, i64>(1)?;
        }
    }
    let mut totals: Vec<_> = totals.into_iter().filter(|(_, bytes)| *bytes > 0).collect();
    totals.sort_unstable_by(|(a_ip, a), (b_ip, b)| b.cmp(a).then_with(|| a_ip.cmp(b_ip)));
    Ok(totals)
}

fn peer_transport(peer: &str) -> (&str, Option<&'static str>) {
    if let Some(address) = peer.strip_suffix("/TCP") {
        (address, Some("TCP"))
    } else if let Some(address) = peer.strip_suffix("/UDP") {
        (address, Some("UDP"))
    } else {
        (peer, None)
    }
}

pub struct PeerTraffic {
    pub protocol: Option<&'static str>,
    pub pid: u32,
    pub comm: String,
    pub peer: String,
    pub host: Option<String>,
    pub source: Option<String>,
    pub tx: i64,
    pub rx: i64,
}

/// Rank per-host traffic and the unattributed remainder of each socket peer.
pub fn query_peers(
    conn: &Connection,
    since: i64,
    tgid: u32,
    top_n: usize,
    name: &str,
    pid_prefix: &str,
) -> Result<Vec<PeerTraffic>> {
    let pid_filter = if tgid == 0 { "" } else { "AND tgid = ?2" };
    let text_filter = "AND (?4 = '' OR instr(lower(comm), lower(?4)) > 0)
                       AND (?5 = '' OR instr(CAST(tgid AS TEXT), ?5) = 1)";
    let sql = format!(
        "WITH attributed AS MATERIALIZED (
             SELECT tgid, comm, peer, host, source, SUM(tx_bytes) AS tx, SUM(rx_bytes) AS rx
             FROM peer_destination_traffic WHERE ts >= ?1 {pid_filter} {text_filter}
             GROUP BY tgid, comm, peer, host, source
         ), combined AS (
             SELECT tgid, comm, peer, host, source, tx, rx, 0 AS deducted FROM attributed
             UNION ALL
             SELECT tgid, comm, peer, NULL, NULL, -SUM(tx), -SUM(rx), 1
             FROM attributed GROUP BY tgid, comm, peer
             UNION ALL
             SELECT tgid, comm, peer, NULL, NULL, SUM(tx_bytes), SUM(rx_bytes), 0
             FROM peer_traffic WHERE ts >= ?1 {pid_filter} {text_filter} GROUP BY tgid, comm, peer
         )
         SELECT tgid, comm, peer, host, source, SUM(tx) AS sent, SUM(rx) AS received
         FROM combined GROUP BY tgid, comm, peer, host, source
         HAVING MAX(deducted) = 0 OR sent > 0 OR received > 0
         ORDER BY sent + received DESC LIMIT ?3"
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let rows = stmt.query_map(params![since, tgid as i64, top_n as i64, name, pid_prefix], |r| {
        let (peer, protocol) = peer_transport(r.get_ref(2)?.as_str()?);
        Ok(PeerTraffic {
            protocol,
            pid: r.get::<_, i64>(0)? as u32,
            comm: r.get(1)?,
            peer: peer.to_owned(),
            host: r.get(3)?,
            source: r.get(4)?,
            tx: r.get(5)?,
            rx: r.get(6)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

#[cfg(test)]
mod peer_destination_tests {
    use super::{PeerSample, create_tables, write_sample, query_peer_ips, query_peers};
    use rusqlite::Connection;

    #[test]
    fn sample_is_idempotent_and_rolls_back_on_failure() {
        let mut writer = Connection::open_in_memory().unwrap();
        create_tables(&writer).unwrap();
        let traffic = [(1, "client".into(), 10, 2)];
        let peer = PeerSample {
            pid: 1, comm: "client".into(), peer: "1.1.1.1:443".into(),
            protocol: "TCP", tx: 10, rx: 2, destination: Some(("example.com", "tls_sni")),
        };
        for _ in 0..2 {
            write_sample(&mut writer, "same", 100, &traffic, std::slice::from_ref(&peer)).unwrap();
        }

        writer.execute_batch("CREATE TRIGGER fail_destination BEFORE INSERT ON peer_destination_traffic
            BEGIN SELECT RAISE(ABORT, 'test failure'); END;").unwrap();
        assert!(write_sample(&mut writer, "failed", 101, &traffic, &[peer]).is_err());
        assert_eq!(super::query_process(&writer, 100, 1).unwrap()[0].2, 10);
        assert_eq!(query_peers(&writer, 100, 1, 10, "", "").unwrap()[0].tx, 10);
    }

    #[test]
    fn peer_ip_totals_merge_ports_processes_and_address_formats() {
        let mut conn = Connection::open_in_memory().unwrap();
        create_tables(&conn).unwrap();
        let samples = [
            (1, "1.1.1.1:443", 5, Some(("example.com", "tls_sni"))),
            (2, "1.1.1.1:80", 4, None),
            (1, "[::ffff:1.1.1.1]:443", 3, None),
            (3, "2001:db8::1:443", 6, None),
            (4, "[2001:0db8::1]:80", 7, None),
            (5, "<family=2>", 800, None),
        ];
        let rows: Vec<_> = samples.into_iter().map(|(pid, peer, tx, destination)| PeerSample {
            pid, comm: pid.to_string(), peer: peer.into(), protocol: if pid == 2 { "UDP" } else { "TCP" }, tx, rx: 1, destination,
        }).collect();
        write_sample(&mut conn, "a", 100, &[], &rows).unwrap();
        write_sample(&mut conn, "b", 99, &[], &rows).unwrap();
        assert_eq!(query_peer_ips(&conn, 100).unwrap(), [("1.1.1.1".parse().unwrap(), 15), ("2001:db8::1".parse().unwrap(), 15)]);
        assert!(query_peer_ips(&conn, 101).unwrap().is_empty());
        let peers = query_peers(&conn, 100, 0, 20, "", "").unwrap();
        assert!(peers.iter().any(|row| row.peer == "1.1.1.1:80" && row.protocol == Some("UDP")));
        assert!(peers.iter().any(|row| row.peer == "1.1.1.1:443" && row.protocol == Some("TCP") && row.host.is_some()));
    }

    #[test]
    fn attributed_traffic_is_split_without_double_counting_older_samples() {
        let mut conn = Connection::open_in_memory().unwrap();
        create_tables(&conn).unwrap();
        let peer = "192.168.0.1:7890";
        conn.execute(
            "INSERT INTO peer_traffic VALUES (100, 42, 'client', ?1, 4, 9)",
            [peer],
        ).unwrap();
        let sample = |host, tx| PeerSample {
            pid: 42,
            comm: "client".into(),
            peer: peer.into(),
            protocol: "",
            tx,
            rx: 1,
            destination: Some((host, "http_connect")),
        };
        write_sample(&mut conn, "a", 101, &[], &[sample("one.example", 10), sample("two.example", 20)]).unwrap();
        write_sample(&mut conn, "b", 101, &[], &[sample("one.example", 7)]).unwrap();
        let rows = query_peers(&conn, 100, 0, 10, "", "").unwrap();
        let totals: Vec<_> = rows.iter().map(|row| (row.host.as_deref(), row.tx, row.rx)).collect();
        assert_eq!(totals, [(Some("two.example"), 20, 1), (Some("one.example"), 17, 2), (None, 4, 9)]);
        let rows = query_peers(&conn, 101, 42, 10, "", "").unwrap();
        assert_eq!(rows.len(), 2);
        assert!(query_peers(&conn, 100, 43, 10, "", "").unwrap().is_empty());
        conn.execute("INSERT INTO peer_traffic VALUES (100, 43, 'other', ?1, 999, 999)", [peer]).unwrap();
        let matching = query_peers(&conn, 100, 0, 1, "LIEN", "").unwrap();
        assert_eq!(matching.len(), 1);
        assert_eq!(matching[0].comm, "client");
        assert!(query_peers(&conn, 100, 0, 10, "%", "").unwrap().is_empty());
        let prefix = query_peers(&conn, 100, 0, 10, "", "4").unwrap();
        assert_eq!(prefix.len(), 4);
        let complete = query_peers(&conn, 100, 0, 10, "", "42").unwrap();
        assert_eq!(complete.len(), 3);
        assert!(complete.iter().all(|row| row.pid == 42));
    }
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
