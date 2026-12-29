//! 各 IP 信息源 API key 的本地管理：~/.config/procnet/config.toml（Mac 走
//! ~/Library/Application Support/procnet/），文件权限 600。
//!
//! 支持的源：ipinfo、iplocate、ipip、ipfo（ip-api / RIPEstat / ip138 免 key，
//! 不在此处配置）。key 只落本地，list 时脱敏显示，绝不进日志/流量输出。

use std::{collections::HashMap, fs, path::PathBuf};

use anyhow::Result;

use crate::db::base_dir;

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
    /// API 服务的访问 token（`procnet api token new` 生成，只存本机，0600）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_token: Option<String>,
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

/// API token 读写（config.toml 权限 600；token 只落本机）
pub fn set_api_token(tok: &str) -> Result<()> {
    let mut cfg = load()?;
    cfg.api_token = Some(tok.to_string());
    save(&cfg)?;
    Ok(())
}

pub fn api_token() -> Result<Option<String>> {
    Ok(load()?.api_token)
}

pub fn clear_api_token() -> Result<()> {
    let mut cfg = load()?;
    cfg.api_token = None;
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
