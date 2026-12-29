//! 各 IP 信息源 API key 的本地管理：~/.config/procnet/config.toml（Mac 走
//! ~/Library/Application Support/procnet/），文件权限 600。
//!
//! 支持的源：ipinfo、iplocate、ipip、ipfo（ip-api / RIPEstat / ip138 免 key，
//! 不在此处配置）。key 只落本地，list 时脱敏显示，绝不进日志/流量输出。

use std::{collections::HashMap, fs, path::PathBuf};

use anyhow::Result;

use crate::db::{self, base_dir};

#[derive(serde::Serialize, serde::Deserialize, Default, Clone)]
pub struct Config {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipinfo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iplocate: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipfo: Option<String>,
}

pub const SOURCES: &[&str] = &["ipinfo", "iplocate", "ipip", "ipfo"];

pub fn path() -> Result<PathBuf> {
    Ok(base_dir()?.join("config.toml"))
}

pub fn load() -> Result<Config> {
    let p = path()?;
    if !p.exists() {
        return Ok(Config::default());
    }
    let text = fs::read_to_string(&p)?;
    if text.trim().is_empty() {
        return Ok(Config::default());
    }
    let cfg: Config = toml::from_str(&text)?;
    Ok(cfg)
}

// Lock the directory inode so replacing config.toml cannot invalidate the lock.
fn lock_config(path: &std::path::Path) -> Result<fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    let dir = fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path.parent().expect("config path has a parent"))?;
    loop {
        if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(dir);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err.into());
        }
    }
}

fn write_config(path: &std::path::Path, doc: &toml::Table) -> Result<()> {
    use std::io::Write;
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().expect("config path has a parent"))?;
    if let Some((_, uid, gid)) = db::sudo_account()? {
        db::chown_root_file(tmp.as_file(), uid, gid)?;
    }
    tmp.write_all(toml::to_string(doc)?.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    Ok(())
}

fn read_config(path: &std::path::Path) -> Result<toml::Table> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(toml::from_str(&text)?),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(toml::Table::new()),
        Err(err) => Err(err.into()),
    }
}

/// set <源> <key>；key 传空串表示删除
pub fn set(source: &str, key: &str) -> Result<()> {
    if !SOURCES.contains(&source) {
        anyhow::bail!("未知源: {source}（可选: {}）", SOURCES.join("/"));
    }
    let path = path()?;
    let _lock = lock_config(&path)?;
    let mut doc = read_config(&path)?;
    if key.is_empty() {
        doc.remove(source);
    } else {
        doc.insert(source.into(), toml::Value::String(key.into()));
    }
    write_config(&path, &doc)
}

pub fn rm(source: &str) -> Result<()> {
    set(source, "")
}

/// 脱敏：前 4 位 + ****
pub fn mask(k: &str) -> String {
    let head: String = k.chars().take(4).collect();
    if k.chars().count() <= 4 {
        format!("{head}…")
    } else {
        format!("{head}****")
    }
}

/// API token 存本地 SQLite 的 meta 表（procnet.db，~/.config/procnet/；
/// 不再放 config.toml——旧值在首次读取时一次性迁移进 db）
const META_API_TOKEN: &str = "api_token";

pub fn set_api_token(tok: &str) -> Result<()> {
    anyhow::ensure!(!tok.trim().is_empty(), "token 不能为空");
    store_api_token(tok)
}

pub fn clear_api_token() -> Result<()> {
    // An empty stored value records revocation even if legacy cleanup failed.
    store_api_token("")
}

fn store_api_token(token: &str) -> Result<()> {
    let conn = db::open()?;
    db::set_meta(&conn, META_API_TOKEN, token)?;
    if std::env::var_os("PROCNET_DB").is_none() {
        warn_cleanup((|| {
            let path = path()?;
            let _lock = lock_config(&path)?;
            let mut doc = read_config(&path)?;
            remove_legacy_token(&path, &mut doc)
        })());
    }
    Ok(())
}

pub fn api_token() -> Result<Option<String>> {
    let mut conn = db::open()?;
    if let Some(token) = db::get_meta(&conn, META_API_TOKEN)? {
        return Ok(nonblank(token));
    }
    if std::env::var_os("PROCNET_DB").is_some() {
        return Ok(None);
    }

    let path = path()?;
    let _lock = lock_config(&path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if let Some(token) = db::get_meta(&tx, META_API_TOKEN)? {
        return Ok(nonblank(token));
    }
    let mut doc = read_config(&path)?;
    let Some(legacy) = doc.get(META_API_TOKEN).and_then(toml::Value::as_str) else {
        anyhow::ensure!(!doc.contains_key(META_API_TOKEN), "旧 API token 必须是字符串");
        return Ok(None);
    };
    let token = nonblank(legacy.to_owned());
    db::set_meta(&tx, META_API_TOKEN, token.as_deref().unwrap_or_default())?;
    tx.commit()?;
    warn_cleanup(remove_legacy_token(&path, &mut doc));
    Ok(token)
}

fn nonblank(token: String) -> Option<String> {
    (!token.trim().is_empty()).then_some(token)
}

fn remove_legacy_token(path: &std::path::Path, doc: &mut toml::Table) -> Result<()> {
    if doc.remove(META_API_TOKEN).is_some() {
        write_config(path, doc)?;
    }
    Ok(())
}

fn warn_cleanup(result: Result<()>) {
    if result.is_err() {
        // TOML errors can contain the original line, including credentials.
        eprintln!("[config] SQLite token 已更新，未能清理 config.toml 中的旧 token");
    }
}

pub fn describe(cfg: &Config) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    if let Some(k) = &cfg.ipinfo {
        out.push(("ipinfo".into(), Some(mask(k))));
    }
    if let Some(k) = &cfg.iplocate {
        out.push(("iplocate".into(), Some(mask(k))));
    }
    if let Some(k) = &cfg.ipip {
        out.push(("ipip".into(), Some(mask(k))));
    }
    if let Some(k) = &cfg.ipfo {
        out.push(("ipfo".into(), Some(mask(k))));
    }
    out
}

/// 某源是否已配置 key
pub fn has_key(cfg: &Config, source: &str) -> bool {
    match source {
        "ipinfo" => cfg.ipinfo.is_some(),
        "iplocate" => cfg.iplocate.is_some(),
        "ipip" => cfg.ipip.is_some(),
        "ipfo" => cfg.ipfo.is_some(),
        _ => false,
    }
}

/// 供 ipintel 用的便捷访问
pub fn key_of<'a>(cfg: &'a Config, source: &str) -> Option<&'a str> {
    match source {
        "ipinfo" => cfg.ipinfo.as_deref(),
        "iplocate" => cfg.iplocate.as_deref(),
        "ipip" => cfg.ipip.as_deref(),
        "ipfo" => cfg.ipfo.as_deref(),
        _ => None,
    }
}

// 保留 HashMap 避免未使用告警（将来可放更多源）
#[allow(dead_code)]
fn _unused() -> HashMap<String, String> {
    HashMap::new()
}
