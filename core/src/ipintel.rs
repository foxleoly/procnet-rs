//! 多源 IP 归属查询：本地 SQLite asn_cache 优先，未命中按「key 可用性」走
//! 8 个在线源，结果写回库并记录 source。

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use anyhow::Result;
use rusqlite::Connection;

use crate::{
    asn::AsnInfo,
    config::{self, Config},
    db,
    fmt::is_private,
};

pub fn run_asn(ips: &[String]) -> Result<()> {
    print_lookup(ips, false);
    Ok(())
}

pub fn run_whois(ips: &[String]) -> Result<()> {
    print_lookup(ips, true);
    Ok(())
}

fn print_lookup(ips: &[String], whois: bool) {
    let mut local = Vec::new();
    let mut public = Vec::new();
    for input in ips {
        let ip = input.trim().to_lowercase();
        if matches!(ip.as_str(), "0.0.0.0" | "::") || (whois && ip.is_empty()) {
            local.push((input, "未连接"));
            continue;
        }
        let mapped = ip.strip_prefix("::ffff:").filter(|v4| !v4.contains(':'));
        if is_private(mapped.unwrap_or(&ip)) {
            local.push((input, "内网/保留"));
        } else {
            public.push(mapped.map(str::to_owned).unwrap_or(ip));
        }
    }
    if !whois {
        for (ip, cell) in &local {
            println!("{:<20} {:<34}  [-]", ip, cell);
        }
    }
    let (info, sources) = resolve_with_source(&public);
    for ip in &public {
        let cell = info.get(ip).and_then(Option::as_ref).map_or_else(|| "-".into(), AsnInfo::display);
        let source = sources.get(ip).map_or("-", String::as_str);
        if whois {
            println!("{:<20} {:<36}  [来源: {source}]", ip, cell);
        } else {
            println!("{:<20} {:<34}  [{source}]", ip, cell);
        }
    }
    if whois {
        for (ip, cell) in local {
            println!("{:<20} {:<36}  [本地: {cell}]", ip, cell);
        }
    } else if !public.is_empty() {
        println!();
        println!("# IP 归属: 本地缓存 → ip-api.com → 兜底源（私网地址不查询）");
    }
}

/// 解析一组 IP（调用方应已剔除私网/空地址）。
pub fn resolve(ips: &[String]) -> HashMap<String, Option<AsnInfo>> {
    resolve_with_source(ips).0
}

/// 解析并附带每个 IP 命中的 source 名。
pub fn resolve_with_source(
    ips: &[String],
) -> (HashMap<String, Option<AsnInfo>>, HashMap<String, String>) {
    resolve_inner(ips, None)
}

/// Limit the time spent trying additional online sources for an HTTP request.
pub fn resolve_until(
    ips: &[String],
    deadline: Instant,
) -> (HashMap<String, Option<AsnInfo>>, HashMap<String, String>) {
    resolve_inner(ips, Some(deadline))
}

fn resolve_inner(
    ips: &[String],
    deadline: Option<Instant>,
) -> (HashMap<String, Option<AsnInfo>>, HashMap<String, String>) {
    if ips.is_empty() {
        return (HashMap::new(), HashMap::new());
    }
    let conn = match db::open() {
        Ok(c) => Some(c),
        Err(e) => {
            eprintln!("[ipintel] 打开 SQLite 失败（{e}），仅走在线源");
            None
        }
    };
    resolve_cached(ips, conn.as_ref(), deadline, |need, info, sources| {
        let cfg = config::load().unwrap_or_default();
        online_only(need, info, sources, &cfg, deadline);
    })
}

fn resolve_cached(
    ips: &[String],
    conn: Option<&Connection>,
    deadline: Option<Instant>,
    lookup: impl FnOnce(&[String], &mut HashMap<String, Option<AsnInfo>>, &mut HashMap<String, String>),
) -> (HashMap<String, Option<AsnInfo>>, HashMap<String, String>) {
    let mut out = HashMap::new();
    let mut sources = HashMap::new();
    let mut need = Vec::new();
    match conn.map(|conn| db::get_asn(conn, ips)) {
        Some(Ok(cached)) => {
            for (ip, hit, source, _, stale) in cached {
                if hit.is_none() || stale {
                    need.push(ip.clone());
                }
                if let Some(info) = hit {
                    let source = if stale { "local(stale)".into() } else { format!("local({source})") };
                    sources.insert(ip.clone(), source);
                    out.insert(ip, Some(info));
                }
            }
        }
        Some(Err(err)) => {
            eprintln!("[ipintel] 读缓存失败（{err}），全部走在线源");
            need.extend_from_slice(ips);
        }
        None => need.extend_from_slice(ips),
    }
    if need.is_empty() {
        return (out, sources);
    }

    // Keep stale entries out of the online results so a miss can reach later providers.
    let mut online = HashMap::new();
    let mut online_sources = HashMap::new();
    lookup(&need, &mut online, &mut online_sources);
    if let Some(conn) = conn {
        for (ip, info) in &online {
            if let Some(end) = deadline {
                let remaining = end.saturating_duration_since(Instant::now());
                if remaining.is_zero() || conn.busy_timeout(remaining.min(Duration::from_secs(5))).is_err() {
                    break;
                }
            }
            if let (Some(info), Some(source)) = (info, online_sources.get(ip)) {
                let _ = db::put_asn(conn, ip, info, source);
            }
        }
    }
    out.extend(online);
    sources.extend(online_sources);
    (out, sources)
}

/// ②③ 在线源降级链
fn online_only(
    ips: &[String],
    out: &mut HashMap<String, Option<AsnInfo>>,
    src: &mut HashMap<String, String>,
    cfg: &Config,
    deadline: Option<Instant>,
) {
    // ② ip-api 批量（永远可用，免费）
    let mut remaining = batch_ipapi(ips, out, src, deadline);
    if remaining.is_empty() {
        return;
    }

    // 有 key 的源先走批量（iplocate 批量）
    if config::has_key(cfg, "iplocate") {
        let Some(agent) = online_agent(deadline, Duration::from_secs(10)) else {
            return;
        };
        if batch_iplocate(&agent, cfg, &remaining, out, src) {
            remaining.retain(|ip| out.get(ip).is_none());
        }
    }
    if remaining.is_empty() {
        return;
    }

    // 逐个兜底
    let shared_agent = deadline.is_none().then(|| online_agent(None, Duration::from_secs(8))).flatten();
    let order: &[&str] = &["iplocate", "ipinfo", "ripe", "ipip", "ipfo", "ip138"];
    for s in order {
        if remaining.is_empty() {
            break;
        }
        for ip in &remaining {
            let limited;
            let agent = if let Some(agent) = &shared_agent {
                agent
            } else {
                let Some(agent) = online_agent(deadline, Duration::from_secs(8)) else {
                    return;
                };
                limited = agent;
                &limited
            };
            if let Some(info) = single_query(agent, cfg, s, ip) {
                out.insert(ip.clone(), Some(info));
                src.insert(ip.clone(), s.to_string());
            }
        }
        remaining.retain(|ip| out.get(ip).is_none());
    }
}

fn online_agent(deadline: Option<Instant>, cap: Duration) -> Option<ureq::Agent> {
    let timeout = deadline.map_or(cap, |end| cap.min(end.saturating_duration_since(Instant::now())));
    (!timeout.is_zero()).then(|| {
        let mut config = ureq::Agent::config_builder().timeout_global(Some(timeout));
        if deadline.is_some() {
            config = config.timeout_resolve(Some(timeout.min(Duration::from_secs(2))));
        }
        ureq::Agent::new_with_config(config.build())
    })
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod tests {
    use super::{online_agent, parse_ip_api_batch, parse_ripe_response, resolve_cached, AsnInfo, Duration, Instant};
    use crate::db;
    use rusqlite::Connection;
    use serde_json::json;

    #[test]
    fn stale_fallback_keeps_its_age_until_a_provider_succeeds() -> anyhow::Result<()> {
        let conn = Connection::open_in_memory()?;
        db::create_tables(&conn)?;
        let ip = "1.1.1.1".to_string();
        let addresses = std::slice::from_ref(&ip);
        let old = AsnInfo { asn: "AS1".into(), org: "old".into(), cc: "US".into() };
        let latest = AsnInfo { asn: "AS2".into(), org: "new".into(), cc: "US".into() };
        for fetched in [0, 1, 1_700_000_000] {
            db::put_asn(&conn, &ip, &old, "ip-api")?;
            conn.execute("UPDATE asn_cache SET fetched = ?1", [fetched])?;
            let attempt = |succeeds| resolve_cached(addresses, Some(&conn), None, |pending, online, sources| {
                assert_eq!(pending, addresses);
                assert!(!online.contains_key(&ip));
                if succeeds {
                    online.insert(ip.clone(), Some(latest.clone()));
                    sources.insert(ip.clone(), "ripe".into());
                }
            });
            let (result, sources) = attempt(false);
            assert_eq!(result[&ip].as_ref(), Some(&old));
            assert_eq!(sources[&ip], "local(stale)");
            assert_eq!(db::get_asn(&conn, addresses)?[0], (ip.clone(), Some(old.clone()), "ip-api".into(), fetched, true));
            let (result, sources) = attempt(true);
            assert_eq!(result[&ip].as_ref(), Some(&latest));
            assert_eq!(sources[&ip], "ripe");
            let (result, sources) = resolve_cached(addresses, Some(&conn), None, |_, _, _| {
                panic!("fresh cache should skip online lookup");
            });
            assert_eq!(result[&ip].as_ref(), Some(&latest));
            assert_eq!(sources[&ip], "local(ripe)");
        }
        Ok(())
    }

    #[test]
    fn provider_response_properties_match_success_and_asn() -> anyhow::Result<()> {
        for status in [Some("success"), Some("fail"), None] {
            for asn in [Some("AS15169 Fixture"), Some(""), None] {
                let mut row = json!({ "query": "8.8.8.8", "as": asn, "countryCode": "US" });
                if let Some(status) = status {
                    row["status"] = json!(status);
                }
                let rows = parse_ip_api_batch(&json!([row]).to_string())?;
                let expected = status != Some("fail") && asn.is_some_and(|value| !value.is_empty());
                assert_eq!(rows.len(), usize::from(expected));
                if expected {
                    assert_eq!(rows[0].as_raw, asn.unwrap());
                }
            }
        }
        for asn in [1, 15169, u32::MAX] {
            let asn = asn.to_string();
            for value in [json!(asn), json!({ "as": asn })] {
                let body = json!({ "status": "ok", "data": { "asns": [value] } });
                assert_eq!(parse_ripe_response(&body).unwrap().asn, format!("AS{asn}"));
            }
        }
        Ok(())
    }

    #[test]
    fn cache_persistence_obeys_remaining_api_deadline_when_sqlite_is_locked() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("lookup.db");
        let conn = Connection::open(&path)?;
        db::create_tables(&conn)?;
        let ip = "1.1.1.1".to_string();
        let source = ip.clone();
        let latest = AsnInfo { asn: "AS1".into(), org: "fixture".into(), cc: "US".into() };
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(0);
        let handle = std::thread::spawn(move || -> anyhow::Result<()> {
            let locker = Connection::open(path)?;
            db::create_tables(&locker)?;
            locker.execute_batch("BEGIN IMMEDIATE")?;
            ready_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(300));
            drop(locker);
            Ok(())
        });
        ready_rx.recv_timeout(Duration::from_secs(2))?;
        let start = Instant::now();
        let deadline = start + Duration::from_millis(40);
        let (rows, sources) = resolve_cached(std::slice::from_ref(&ip), Some(&conn), Some(deadline), |_, found, names| {
            found.insert(ip.clone(), Some(latest.clone()));
            names.insert(ip.clone(), "fixture".into());
        });
        assert_eq!(rows[&ip].as_ref(), Some(&latest));
        assert_eq!(sources[&ip], "fixture");
        assert!(start.elapsed() < Duration::from_millis(150), "waited {:?}", start.elapsed());
        handle.join().unwrap()?;
        assert!(db::get_asn(&conn, &[source])?[0].1.is_none());
        Ok(())
    }

    #[test]
    fn expired_deadline_does_not_start_an_online_request() {
        assert!(online_agent(Some(Instant::now()), Duration::from_secs(8)).is_none());
    }

    #[test]
    fn remaining_budget_caps_upstream_timeouts() {
        let budget = Duration::from_millis(250);
        let agent = online_agent(Some(Instant::now() + budget), Duration::from_secs(8)).unwrap();
        let timeouts = agent.config().timeouts();
        assert!(timeouts.global.unwrap() <= budget);
        assert!(timeouts.resolve.unwrap() <= budget);
    }
}

fn single_query(agent: &ureq::Agent, cfg: &Config, source: &str, ip: &str) -> Option<AsnInfo> {
    match source {
        "iplocate" => single_iplocate(agent, cfg, ip),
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
    deadline: Option<Instant>,
) -> Vec<String> {
    let mut unresolved = Vec::new();
    const MAX: usize = 100;
    for (index, chunk) in ips.chunks(MAX).enumerate() {
        if index > 0 {
            let pause = Duration::from_millis(1400);
            if deadline.is_some_and(|end| end.saturating_duration_since(Instant::now()) <= pause) {
                unresolved.extend_from_slice(&ips[index * MAX..]);
                break;
            }
            std::thread::sleep(pause);
        }
        let Some(agent) = online_agent(deadline, Duration::from_secs(10)) else {
            unresolved.extend_from_slice(&ips[index * MAX..]);
            break;
        };
        match api_batch(&agent, chunk) {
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
                for ip in chunk {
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

fn api_batch(agent: &ureq::Agent, ips: &[String]) -> Result<Vec<IpApiRow>> {
    let url = "http://ip-api.com/batch?fields=query,as,org,countryCode,status";
    let body = serde_json::to_vec(ips)?;
    let mut resp = agent
        .post(url)
        .header("Content-Type", "application/json")
        .send(body)?;
    let text = resp.body_mut().read_to_string()?;
    parse_ip_api_batch(&text)
}

fn parse_ip_api_batch(text: &str) -> Result<Vec<IpApiRow>> {
    let resp_list: Vec<IpApiResp> = serde_json::from_str(text)?;
    Ok(resp_list
        .into_iter()
        // 只信真正带归属字段的响应：status 成功且 as 非空。
        // 失败/回显（status=fail 或无 as）不进结果，留待 fallback 源覆盖。
        .filter(|r| r.status == "success" && !r.as_field.as_deref().unwrap_or("").is_empty())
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

fn single_iplocate(agent: &ureq::Agent, cfg: &Config, ip: &str) -> Option<AsnInfo> {
    // 配了 key 就带上（iplocate 文档：每个请求都鉴权；免 key 也能拿基础字段）
    let url = match config::key_of(cfg, "iplocate") {
        Some(k) => format!("https://iplocate.io/api/lookup/{ip}?apikey={k}"),
        None => format!("https://iplocate.io/api/lookup/{ip}"),
    };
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
    parse_ripe_response(&serde_json::from_str(&text).ok()?)
}

fn parse_ripe_response(v: &serde_json::Value) -> Option<AsnInfo> {
    if v.get("status").and_then(|s| s.as_str()) != Some("ok") {
        return None;
    }
    let asns = v.get("data")?.get("asns")?.as_array()?;
    if asns.is_empty() {
        return None;
    }
    // RIPEstat 的 asns 可能是对象列表（{"as": "15169", "origin": ...}），
    // 也可能是标量字符串列表（["15169"]）——两种都要兼容。
    let first = match &asns[0] {
        serde_json::Value::String(s) => s.as_str().to_string(),
        serde_json::Value::Object(o) => {
            o.get("as").and_then(|a| a.as_str()).unwrap_or("").to_string()
        }
        _ => String::new(),
    };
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
