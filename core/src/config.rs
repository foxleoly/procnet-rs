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

/// 写回 config.toml（权限 600）
pub fn save(cfg: &Config) -> Result<()> {
    let p = path()?;
    let text = toml::to_string(cfg)?;
    fs::write(&p, text)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// set <源> <key>；key 传空串表示删除
pub fn set(source: &str, key: &str) -> Result<()> {
    if !SOURCES.contains(&source) {
        anyhow::bail!("未知源: {source}（可选: {}）", SOURCES.join("/"));
    }
    let mut cfg = load()?;
    let f = field_mut(&mut cfg, source);
    if key.is_empty() {
        *f = None;
    } else {
        *f = Some(key.to_string());
    }
    save(&cfg)?;
    Ok(())
}

pub fn rm(source: &str) -> Result<()> {
    set(source, "")
}

fn field_mut<'a>(cfg: &'a mut Config, source: &str) -> &'a mut Option<String> {
    match source {
        "ipinfo" => &mut cfg.ipinfo,
        "iplocate" => &mut cfg.iplocate,
        "ipip" => &mut cfg.ipip,
        _ => &mut cfg.ipfo,
    }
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
    let conn = db::open()?;
    db::set_meta(&conn, META_API_TOKEN, tok)?;
    drop_legacy_api_token_key()?;
    Ok(())
}

pub fn api_token() -> Result<Option<String>> {
    let conn = db::open()?;
    if let Some(t) = db::get_meta(&conn, META_API_TOKEN)? {
        return Ok(Some(t));
    }
    // 一次性迁移：旧版存在 config.toml 里，搬进 db（写 meta 表）再清掉 config 里的旧 key
    if let Some(legacy) = read_legacy_api_token()? {
        db::set_meta(&conn, META_API_TOKEN, &legacy)?;
        drop_legacy_api_token_key()?;
        return Ok(Some(legacy));
    }
    Ok(None)
}

pub fn clear_api_token() -> Result<()> {
    let conn = db::open()?;
    db::del_meta(&conn, META_API_TOKEN)?;
    drop_legacy_api_token_key()?;
    Ok(())
}

/// 读旧版 config.toml 里的 api_token（迁移前它存在那里）
fn read_legacy_api_token() -> Result<Option<String>> {
    #[derive(serde::Deserialize)]
    struct Legacy {
        api_token: Option<String>,
    }
    let p = path()?;
    let Ok(text) = fs::read_to_string(&p) else {
        return Ok(None);
    };
    if text.trim().is_empty() {
        return Ok(None);
    }
    Ok(toml::from_str::<Legacy>(&text)?.api_token)
}

/// 重写 config.toml 去掉遗留的 api_token key（其他字段原样保留）
fn drop_legacy_api_token_key() -> Result<()> {
    let p = path()?;
    let Ok(text) = fs::read_to_string(&p) else {
        return Ok(());
    };
    if !text.contains("api_token") {
        return Ok(());
    }
    let cfg = load()?; // 新 Config 已无该字段，解析时忽略
    save(&cfg)?;
    Ok(())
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
