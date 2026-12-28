//! ASN 查询：ip-api.com 批量接口 + 7 天磁盘缓存 + 私网本地过滤。
//!
//! 设计：私网/空地址由调用方在查询前剔除（绝不外发）；结果缓存到
//! ~/.cache/procnet/asn-cache.json（TTL 7 天）；API 失败时回退过期缓存，
//! 再没有则返回 None（表格显示 "-"）。ip-api.com 免费档限速 45 请求/分钟、
//! 单批最多 100 个 IP，超出时分批并在批间 sleep。

use std::{
    collections::HashMap,
    fs,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const TTL_SECS: u64 = 7 * 26 * 3600 / 4; // 7 天
const MAX_BATCH: usize = 100;
const API_URL: &str =
    "http://ip-api.com/batch?fields=query,as,org,countryCode,status,message";

/// 一个 IP 的归属信息
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsnInfo {
    /// ASN 标识，如 "AS13335"（可能为空）
    pub asn: String,
    /// 组织名，如 "Cloudflare, Inc."
    pub org: String,
    /// 国家/地区码，如 "US"
    pub cc: String,
}

impl AsnInfo {
    /// 表格显示："AS13335 Cloudflare, Inc. US"（org 截断 26 字符，对齐 C 版 %.26s）
    pub fn display(&self) -> String {
        let org: String = self.org.chars().take(26).collect();
        format!("{} {} {}", self.asn, org, self.cc).trim().to_string()
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CacheFile {
    entries: HashMap<String, CacheEntry>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CacheEntry {
    asn: String,
    org: String,
    cc: String,
    ts: u64,
}

#[derive(serde::Deserialize)]
struct ApiResp {
    query: Option<String>,
    status: String,
    #[serde(rename = "as")]
    as_field: Option<String>,
    #[serde(rename = "countryCode")]
    country_code: Option<String>,
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn cache_path() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".cache/procnet/asn-cache.json"))
}

/// 批量解析 IP → 归属。入参应为已剔除私网/空地址的 IP 列表。
/// 返回 ip → Option<AsnInfo>（None = 查不到且无缓存）。
pub fn resolve_batch(ips: &[String]) -> HashMap<String, Option<AsnInfo>> {
    let mut out: HashMap<String, Option<AsnInfo>> = HashMap::new();
    let mut cache: HashMap<String, (AsnInfo, u64)> = HashMap::new();
    let now = now_secs();

    // 读缓存（含过期项——API 失败时作回退）
    if let Some(p) = cache_path() {
        if let Ok(bytes) = fs::read(&p) {
            if let Ok(cf) = serde_json::from_slice::<CacheFile>(&bytes) {
                for (ip, e) in cf.entries {
                    cache.insert(ip, (AsnInfo { asn: e.asn, org: e.org, cc: e.cc }, e.ts));
                }
            }
        }
    }

    // 先吃未过期的缓存
    let mut need: Vec<String> = Vec::new();
    for ip in ips {
        if let Some((info, ts)) = cache.get(ip) {
            if now.saturating_sub(*ts) <= TTL_SECS {
                out.insert(ip.clone(), Some(info.clone()));
                continue;
            }
        }
        need.push(ip.clone());
    }
    need.sort();
    need.dedup();

    // 分批查 API（看门狗强制限时：网络被黑洞时 ureq 可能永久挂起，
    // 超时的线程泄漏无所谓——主线程继续，进程退出不受阻塞线程影响）
    let chunks: Vec<&[String]> = need.chunks(MAX_BATCH).collect();
    let mut api_ok_any = false;
    for (bi, chunk) in chunks.iter().enumerate() {
        match api_batch_watchdog(chunk) {
            Ok(results) => {
                api_ok_any = true;
                for (ip, info) in results {
                    cache.insert(ip.clone(), (info.clone(), now));
                    out.insert(ip, Some(info));
                }
            }
            Err(e) => {
                eprintln!("[asn] API 查询失败: {e}");
            }
        }
        if bi + 1 < chunks.len() && need.len() > MAX_BATCH {
            std::thread::sleep(Duration::from_millis(1400)); // 45 请求/分钟限速
        }
    }

    // API 没覆盖的：回退过期缓存，再没有就 None
    for ip in &need {
        if out.contains_key(ip) {
            continue;
        }
        if let Some((info, _)) = cache.get(ip) {
            out.insert(ip.clone(), Some(info.clone()));
        } else {
            out.insert(ip.clone(), None);
        }
    }

    // 写回缓存（仅当 API 成功过；7 天 TTL 在读取侧过滤）
    if api_ok_any {
        if let Some(p) = cache_path() {
            if let Some(dir) = p.parent() {
                let _ = fs::create_dir_all(dir);
            }
            let cf = CacheFile {
                entries: cache
                    .into_iter()
                    .map(|(ip, (info, ts))| {
                        (ip, CacheEntry { asn: info.asn, org: info.org, cc: info.cc, ts })
                    })
                    .collect(),
            };
            if let Ok(json) = serde_json::to_vec(&cf) {
                let _ = fs::write(p, json);
            }
        }
    }
    out
}

/// 带 20 秒硬超时的 API 批查询。超时视为失败（回退缓存）。
fn api_batch_watchdog(ips: &[String]) -> anyhow::Result<Vec<(String, AsnInfo)>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let ips = ips.to_vec();
    std::thread::spawn(move || {
        let _ = tx.send(api_batch(&ips));
    });
    match rx.recv_timeout(Duration::from_secs(20)) {
        Ok(r) => r,
        Err(_) => {
            eprintln!("[asn] API 查询超时（20s），本批跳过");
            Err(anyhow::anyhow!("api timeout"))
        }
    }
}

fn api_batch(ips: &[String]) -> anyhow::Result<Vec<(String, AsnInfo)>> {
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .build();
    let agent = ureq::Agent::new_with_config(agent);
    let body = serde_json::to_vec(ips)?;
    let mut resp = agent
        .post(API_URL)
        .header("Content-Type", "application/json")
        .send(body)?;
    let text = resp.body_mut().read_to_string()?;
    let list: Vec<ApiResp> = serde_json::from_str(&text)?;
    let mut out = Vec::new();
    for r in list {
        if r.status != "success" {
            continue;
        }
        let ip = r.query.unwrap_or_default();
        let as_field = r.as_field.unwrap_or_default();
        let mut it = as_field.splitn(2, ' ');
        let asn = it.next().unwrap_or("").trim().to_string();
        let org = it.next().unwrap_or("").trim().to_string();
        out.push((ip, AsnInfo { asn, org, cc: r.country_code.unwrap_or_default() }));
    }
    Ok(out)
}
