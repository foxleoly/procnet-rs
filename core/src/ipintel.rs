//! 多源 IP 归属查询：本地 SQLite asn_cache 优先，未命中按「key 可用性」走
//! 8 个在线源，结果写回库并记录 source。

use std::{
    collections::HashMap,
    time::Duration,
};

use anyhow::Result;
use rusqlite::Connection;

use crate::{
    asn::AsnInfo,
    config::{self, Config},
    db,
    fmt::is_private,
};

/// 解析一组 IP（调用方应已剔除私网/空地址）。
pub fn resolve(ips: &[String]) -> HashMap<String, Option<AsnInfo>> {
    resolve_with_source(ips).0
}

/// 解析并附带每个 IP 命中的 source 名。
pub fn resolve_with_source(
    ips: &[String],
) -> (HashMap<String, Option<AsnInfo>>, HashMap<String, String>) {
    let mut out: HashMap<String, Option<AsnInfo>> = HashMap::new();
    let mut src: HashMap<String, String> = HashMap::new();
    if ips.is_empty() {
        return (out, src);
    }

    // ① 本地缓存（含过期项——回退用）
    let mut conn_opt: Option<Connection> = match db::open() {
        Ok(c) => Some(c),
        Err(e) => {
            eprintln!("[ipintel] 打开 SQLite 失败（{e}），仅走在线源");
            None
        }
    };
    let mut need: Vec<String> = Vec::new();
    if let Some(conn) = &conn_opt {
        let cached = db::get_asn(conn, ips).unwrap_or_default();
        for (ip, hit, source, _fetched, stale) in cached {
            match hit {
                Some(info) => {
                    out.insert(ip.clone(), Some(info.clone()));
                    src.insert(
                        ip,
                        if stale {
                            "local(stale)".to_string()
                        } else {
                            format!("local({source})")
                        },
                    );
                }
                None => need.push(ip),
            }
        }
    } else {
        need = ips.to_vec();
    }

    // ②③ 在线源补齐
    if !need.is_empty() {
        let cfg = config::load().unwrap_or_default();
        online_only(&need, &mut out, &mut src, &cfg);
    }

    // 写回库（仅在线源新解析成功的）
    if let Some(conn) = &mut conn_opt {
        for (ip, info) in &out {
            if let Some(info) = info {
                let s = src.get(ip).cloned().unwrap_or_else(|| "ip-api".into());
                let clean: String = s
                    .split('(')
                    .next()
                    .unwrap_or(&s)
                    .chars()
                    .filter(|c| *c != ' ')
                    .collect();
                if clean.starts_with("local") {
                    continue; // 本地命中不重复写
                }
                let _ = db::put_asn(conn, ip, info, &clean);
            }
        }
    }
    (out, src)
}

/// ②③ 在线源降级链
fn online_only(
    ips: &[String],
    out: &mut HashMap<String, Option<AsnInfo>>,
    src: &mut HashMap<String, String>,
    cfg: &Config,
) {
    let mut remaining: Vec<String> = ips.to_vec();

    // ② ip-api 批量（永远可用，免费）
    remaining = batch_ipapi(&remaining, out, src);
    if remaining.is_empty() {
        return;
    }

    // 有 key 的源先走批量（iplocate 批量）
    if has_key_local(cfg, "iplocate") {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(10)))
            .build();
        let agent = ureq::Agent::new_with_config(agent);
        if batch_iplocate(&agent, cfg, &remaining, out, src) {
            remaining.retain(|ip| out.get(ip).is_none());
        }
    }
    if remaining.is_empty() {
        return;
    }

    // 逐个兜底
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(8)))
        .build();
    let agent = ureq::Agent::new_with_config(agent);
    let order: &[&str] = &["iplocate", "ipinfo", "ripe", "ipip", "ipfo", "ip138"];
    for s in order {
        if remaining.is_empty() {
            break;
        }
        for ip in remaining.clone() {
            if let Some(info) = single_query(&agent, cfg, s, &ip) {
                out.insert(ip.clone(), Some(info));
                src.insert(ip, s.to_string());
            }
        }
        remaining.retain(|ip| out.get(ip).is_none());
    }
}

fn has_key_local(cfg: &Config, s: &str) -> bool {
    config::has_key(cfg, s)
}

fn single_query(agent: &ureq::Agent, cfg: &Config, source: &str, ip: &str) -> Option<AsnInfo> {
    match source {
        "iplocate" => single_iplocate(agent, ip),
        "ipinfo" => single_ipinfo(agent, cfg, ip),
        "ripe" => single_ripe(agent, ip),
        "ipip" => single_ipip(agent, cfg, ip),
        "ipfo" => single_ipfo(agent, cfg, ip),
        "ip138" => single_ip138(agent, ip),
        _ => None,
    }
}

/// ip-api.com 批量；返回「未覆盖」的 IP 列表
fn batch_ipapi(
    ips: &[String],
    out: &mut HashMap<String, Option<AsnInfo>>,
    src: &mut HashMap<String, String>,
) -> Vec<String> {
    let mut unresolved: Vec<String> = Vec::new();
    if ips.is_empty() {
        return unresolved;
    }
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .build();
    let agent = ureq::Agent::new_with_config(agent);
    const MAX: usize = 100;
    for chunk in ips.chunks(MAX) {
        let chunk: Vec<String> = chunk.to_vec();
        match api_batch_watchdog(&agent, &chunk) {
            Ok(list) => {
                let got: std::collections::HashSet<String> =
                    list.iter().map(|r| r.ip.clone()).collect();
                for r in list {
                    let (a, o) = split_asn(&r.as_raw);
                    out.insert(
                        r.ip.clone(),
                        Some(AsnInfo {
                            asn: a,
                            org: o,
                            cc: r.cc,
                        }),
                    );
                    src.insert(r.ip.clone(), "ip-api".to_string());
                }
                for ip in &chunk {
                    if !got.contains(ip) {
                        unresolved.push(ip.clone());
                    }
                }
            }
            Err(e) => {
                eprintln!("[ipintel] ip-api 批量失败: {e}");
                unresolved.extend(chunk.iter().cloned());
            }
        }
        if chunk.len() < MAX {
            break;
        }
        std::thread::sleep(Duration::from_millis(1400));
    }
    unresolved.dedup();
    unresolved
}

fn split_asn(raw: &str) -> (String, String) {
    let mut it = raw.splitn(2, ' ');
    let a = it.next().unwrap_or("").trim().to_string();
    let o = it.next().unwrap_or("").trim().to_string();
    (a, o)
}

fn api_batch_watchdog(agent: &ureq::Agent, ips: &[String]) -> Result<Vec<IpApiRow>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let ips = ips.to_vec();
    let agent_clone = agent.clone();
    std::thread::spawn(move || {
        let _ = tx.send(api_batch(&agent_clone, &ips));
    });
    match rx.recv_timeout(Duration::from_secs(20)) {
        Ok(r) => r,
        Err(_) => {
            eprintln!("[ipintel] ip-api 20s 超时，本批跳过");
            Err(anyhow::anyhow!("ip-api timeout"))
        }
    }
}

fn api_batch(agent: &ureq::Agent, ips: &[String]) -> Result<Vec<IpApiRow>> {
    let url = "http://ip-api.com/batch?fields=query,as,org,countryCode";
    let body = serde_json::to_vec(ips)?;
    let mut resp = agent
        .post(url)
        .header("Content-Type", "application/json")
        .send(body)?;
    let text = resp.body_mut().read_to_string()?;
    let resp_list: Vec<IpApiResp> = serde_json::from_str(&text)?;
    Ok(resp_list
        .into_iter()
        .filter(|r| r.status == "success")
        .map(|r| IpApiRow {
            ip: r.query.unwrap_or_default(),
            as_raw: r.as_field.unwrap_or_default(),
            cc: r.country_code.unwrap_or_default(),
        })
        .collect())
}

#[derive(Clone)]
struct IpApiRow {
    ip: String,
    as_raw: String,
    cc: String,
}

#[derive(serde::Deserialize)]
struct IpApiResp {
    query: Option<String>,
    /// 成功时 API 省略 status；失败时才有 "fail"。缺省视为成功。
    #[serde(default = "default_status")]
    status: String,
    #[serde(rename = "as")]
    as_field: Option<String>,
    #[serde(rename = "countryCode")]
    country_code: Option<String>,
}

fn default_status() -> String {
    "success".to_string()
}

/// iplocate 批量（需 key）
fn batch_iplocate(
    agent: &ureq::Agent,
    cfg: &Config,
    ips: &[String],
    out: &mut HashMap<String, Option<AsnInfo>>,
    src: &mut HashMap<String, String>,
) -> bool {
    let key = match config::key_of(cfg, "iplocate") {
        Some(k) => k.to_string(),
        None => return false,
    };
    let url = format!("https://iplocate.io/api/batch?apikey={key}");
    let body = serde_json::to_vec(ips).unwrap_or_default();
    let mut resp = match agent
        .post(&url)
        .header("Content-Type", "application/json")
        .send(body)
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[ipintel] iplocate 批量失败: {e}");
            return false;
        }
    };
    let text = match resp.body_mut().read_to_string() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[ipintel] iplocate 读响应失败: {e}");
            return false;
        }
    };
    let parsed: serde_json::Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("[ipintel] iplocate JSON 解析失败: {e}");
            return false;
        }
    };
    if let Some(obj) = parsed.as_object() {
        for (ip, v) in obj {
            if let Some(info) = parse_iplocate_value(v) {
                out.insert(ip.clone(), Some(info));
                src.insert(ip.clone(), "iplocate".to_string());
            }
        }
    }
    true
}

fn parse_iplocate_value(v: &serde_json::Value) -> Option<AsnInfo> {
    if v.get("error").is_some() {
        return None;
    }
    let asn_block = v.get("asn")?;
    let asn_no = asn_block.get("asn")?.as_str().unwrap_or("").to_string();
    let name = asn_block.get("name")?.as_str().unwrap_or("").to_string();
    let cc = v
        .get("country_code")?
        .as_str()
        .unwrap_or("")
        .to_string();
    if asn_no.is_empty() && name.is_empty() {
        return None;
    }
    Some(AsnInfo {
        asn: asn_no,
        org: name,
        cc,
    })
}

fn single_iplocate(agent: &ureq::Agent, ip: &str) -> Option<AsnInfo> {
    let url = format!("https://iplocate.io/api/lookup/{ip}");
    let text = fetch(agent, &url, None)?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    parse_iplocate_value(&v)
}

fn single_ipinfo(agent: &ureq::Agent, cfg: &Config, ip: &str) -> Option<AsnInfo> {
    let mut url = format!("https://ipinfo.io/{ip}/json");
    if let Some(k) = config::key_of(cfg, "ipinfo") {
        url.push_str(&format!("?token={k}"));
    }
    let text = fetch(agent, &url, None)?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let asn_block = v.get("as").or_else(|| v.get("asn"));
    let asn_no = asn_block
        .and_then(|a| a.get("asn"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let name = asn_block
        .and_then(|a| a.get("name"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let org = if name.is_empty() {
        v.get("org")
            .and_then(|o| o.as_str())
            .unwrap_or("")
            .to_string()
    } else {
        name
    };
    let cc = v
        .get("country")
        .and_then(|c| c.as_str())
        .unwrap_or("")
        .to_string();
    if asn_no.is_empty() && org.is_empty() {
        return None;
    }
    Some(AsnInfo {
        asn: asn_no,
        org,
        cc,
    })
}

fn single_ripe(agent: &ureq::Agent, ip: &str) -> Option<AsnInfo> {
    let url = format!(
        "https://stat.ripe.net/data/network-info/data.json?resource={ip}"
    );
    let text = fetch(agent, &url, None)?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    if v.get("status").and_then(|s| s.as_str()) != Some("ok") {
        return None;
    }
    let asns = v.get("data")?.get("asns")?.as_array()?;
    if asns.is_empty() {
        return None;
    }
    let first = asns[0].get("as").and_then(|a| a.as_str()).unwrap_or("");
    if first.is_empty() {
        return None;
    }
    Some(AsnInfo {
        asn: format!("AS{first}"),
        org: String::new(),
        cc: String::new(),
    })
}

fn single_ipip(agent: &ureq::Agent, cfg: &Config, ip: &str) -> Option<AsnInfo> {
    let tok = config::key_of(cfg, "ipip")?;
    let url = format!("https://ipapi.ipip.net/query/{ip}");
    let text = fetch(agent, &url, Some(("Token", tok)))?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    if v.get("ret").and_then(|s| s.as_str()) != Some("ok") {
        return None;
    }
    let loc = v.get("data")?.get("location")?;
    let isp = loc
        .get("isp_domain")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let cc = loc
        .get("country_code")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    Some(AsnInfo {
        asn: String::new(),
        org: isp,
        cc,
    })
}

fn single_ipfo(agent: &ureq::Agent, cfg: &Config, ip: &str) -> Option<AsnInfo> {
    let key = config::key_of(cfg, "ipfo")?;
    let url = format!("https://api.ipfo.net/{ip}/whois?api_key={key}");
    let text = fetch(agent, &url, None)?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let arr = v.get("data")?.as_array()?;
    let first = arr.first()?;
    let asn = first
        .get("asn")
        .and_then(|a| a.as_str())
        .unwrap_or("")
        .to_string();
    let org = first
        .get("org")
        .and_then(|o| o.as_str())
        .unwrap_or("")
        .to_string();
    let cc = first
        .get("country")
        .and_then(|c| c.as_str())
        .unwrap_or("")
        .to_string();
    if asn.is_empty() && org.is_empty() {
        return None;
    }
    Some(AsnInfo { asn, org, cc })
}

fn single_ip138(agent: &ureq::Agent, ip: &str) -> Option<AsnInfo> {
    let url =
        format!("https://whois.pconline.com.cn/ipJson.jsp?ip={ip}&json=true");
    let text = fetch(agent, &url, None)?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let pro = v
        .get("pro")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let city = v
        .get("city")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let isp = v
        .get("isp")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    if pro.is_empty() && city.is_empty() && isp.is_empty() {
        return None;
    }
    let org = if isp.is_empty() {
        format!("{pro} {city}").trim().to_string()
    } else {
        isp
    };
    Some(AsnInfo {
        asn: String::new(),
        org,
        cc: "CN".to_string(),
    })
}

fn fetch(agent: &ureq::Agent, url: &str, hdr: Option<(&str, &str)>) -> Option<String> {
    let mut req = agent.get(url);
    if let Some((k, v)) = hdr {
        req = req.header(k, v);
    }
    let mut resp = req.call().ok()?;
    resp.body_mut().read_to_string().ok()
}

// 兼容旧接口
pub fn resolve_batch(ips: &[String]) -> HashMap<String, Option<AsnInfo>> {
    resolve(ips)
}

/// 私网地址永远不查
pub fn is_private_addr(ip: &str) -> bool {
    is_private(ip)
}

pub fn validate_ip(ip: &str) -> bool {
    use std::str::FromStr;
    std::net::IpAddr::from_str(ip).is_ok()
}
