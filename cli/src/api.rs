//! api 模式：本地 HTTP JSON API + token 鉴权。
//!
//! 数据源是 SQLite（`procnet log` 采集的增量 + ASN 缓存），所以 serve 本身
//! 不需要 root；实时 eBPF 数据不在 v1 范围。
//!
//! 端点（GET，JSON）：
//!   /api/health   服务状态 + 数据新鲜度（开放）
//!   /api/traffic  窗口内每进程流量（?since=<sec>&pid=<tgid>）
//!   /api/peers    窗口内 进程×对端 top N（?since&pid&top&asn=<0|1>，附本地 ASN 缓存）
//!   /api/asn      IP 归属（?ip=a,b,c；缓存→在线降级链，私网本地过滤不外发）
//!
//! 鉴权：`procnet api token new` 生成 token 存本地 SQLite db（meta 表）。
//! 配了 token 时数据端点要 `Authorization: Bearer <tok>` 或 `?token=<tok>`；
//! 没配 token 时只允许监听回环（启动期强制），非回环监听必须先有 token。

use std::{
    collections::HashMap,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::SystemTime,
};

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use tiny_http::{Header, Method, Response, Server, StatusCode};

use procnet_core::{config, db, fmt, ipintel};

const DEFAULT_LISTEN: &str = "127.0.0.1:8787";
const MAX_SINCE: i64 = 7 * 86_400; // 与 SQLite 保留期一致

// ---------- serve ----------

pub fn serve(args: &[String]) -> Result<()> {
    let mut listen: SocketAddr = parse_listen(DEFAULT_LISTEN)?;
    let mut cli_token: Option<String> = None;
    let mut web_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" => {
                let v = args
                    .get(i + 1)
                    .cloned()
                    .ok_or_else(|| anyhow!("--listen 需要一个值（如 0.0.0.0:8787 或 8787）"))?;
                listen = parse_listen(&v)?;
                i += 2;
            }
            "--token" => {
                cli_token = Some(
                    args.get(i + 1)
                        .cloned()
                        .ok_or_else(|| anyhow!("--token 需要一个值"))?,
                );
                i += 2;
            }
            "--web-dir" => {
                let v = args
                    .get(i + 1)
                    .cloned()
                    .ok_or_else(|| anyhow!("--web-dir 需要一个目录路径（如 web/dist）"))?;
                let p = PathBuf::from(&v);
                if !p.is_dir() {
                    bail!("--web-dir 目录不存在: {v}（先 pnpm build，或填已构建的静态目录）");
                }
                web_dir = Some(p.canonicalize()?);
                i += 2;
            }
            "-h" | "--help" => {
                usage_api();
                return Ok(());
            }
            other => bail!("未知参数 {other}（serve 选项: --listen ADDR / --token TOK / --web-dir DIR / -h）"),
        }
    }

    // token 优先级：--token > 本地 SQLite db（meta 表）
    let token = match cli_token {
        Some(t) if !t.is_empty() => Some(t),
        Some(_) => bail!("--token 不能为空"),
        None => config::api_token()?,
    };

    // 非回环监听必须有 token（远程访问的强制鉴权）
    if token.is_none() && !listen.ip().is_loopback() {
        bail!(
            "监听 {listen}（非本机地址）必须配 token：先 `procnet api token new`，\
             再 `procnet api serve --listen {listen}`（token 已在 config 里会自动生效）"
        );
    }

    let server =
        Server::http(listen).map_err(|e| anyhow!(e.to_string()))?;
    let dbp = db::db_path()?;
    println!("procnet API:  http://{listen}    数据源: {}", dbp.display());
    println!(
        "鉴权: {}",
        if token.is_some() {
            "token 必需（Authorization: Bearer <tok> 或 ?token=<tok>）"
        } else {
            "开放（仅本机回环）"
        }
    );
    println!("端点: /api/health /api/traffic /api/peers /api/asn    Ctrl-C 退出");
    if let Some(wd) = &web_dir {
        println!(
            "Web UI: 服务 {}（/ 下非 /api 路径 → 静态文件/SPA 回退 index.html）",
            wd.display()
        );
    }
    eprintln!("[api] 监听 {listen}，Ctrl-C 退出");

    for req in server.incoming_requests() {
        handle_one(req, token.as_deref(), web_dir.as_deref());
    }
    Ok(())
}

fn parse_listen(v: &str) -> Result<SocketAddr> {
    if v.contains(':') {
        v.parse()
            .with_context(|| format!("listen 地址无效: {v}（形如 127.0.0.1:8787 / 0.0.0.0:8787）"))
    } else {
        format!("127.0.0.1:{v}").parse().with_context(|| format!("端口无效: {v}"))
    }
}

// ---------- 请求处理 ----------

fn handle_one(req: tiny_http::Request, token: Option<&str>, web_dir: Option<&Path>) {
    let url = req.url().to_string();
    let (path, query) = match url.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (url, String::new()),
    };

    // 静态 Web UI（--web-dir）：非 /api 路径走文件服务（SPA 回退 index.html）。
    // 注意边界：/api-settings 这类页面 URL 不是 API 路径。
    let is_api = path == "/api" || path.starts_with("/api/");
    if let Some(wd) = web_dir {
        if !is_api {
            let resp = serve_static(wd, &path);
            let _ = req.respond(resp);
            return;
        }
    }

    let out: (StatusCode, Value) = match req.method() {
        Method::Options => (StatusCode(204), json!({ "cors": "GET, OPTIONS" })),
        m if *m != Method::Get => (
            StatusCode(405),
            json!({ "error": "method not allowed（仅 GET/OPTIONS）" }),
        ),
        _ => match path.as_str() {
            "/" => (
                StatusCode(404),
                json!({ "error": "not found", "hint": "API 端点在 /api/ 下: /api/health /api/traffic /api/peers /api/asn" }),
            ),
            "/api/health" => api_health(token),
            p @ ("/api/traffic" | "/api/peers" | "/api/asn") => {
                let (code, val) = match p {
                    "/api/traffic" => api_traffic(&query),
                    "/api/peers" => api_peers(&query),
                    _ => api_asn(&query),
                };
                if authorized(req.headers(), &query, token) {
                    (code, val)
                } else {
                    unauthorized()
                }
            }
            _ => (
                StatusCode(404),
                json!({
                    "error": format!("端点不存在: {path}（可用: /api/health /api/traffic /api/peers /api/asn）"),
                }),
            ),
        },
    };

    // tiny_http 0.12：from_bytes 返回 Result；这里的字段/值都是静态字面量，失败即 bug
    let hdr = |f: &'static [u8], v: &'static [u8]| {
        Header::from_bytes(f, v).expect("静态 header 字面量不应失败")
    };
    let mut resp = Response::from_string(out.1.to_string()).with_status_code(out.0);
    for h in [
        hdr(b"Content-Type", b"application/json; charset=utf-8"),
        // 浏览器跨端调用（别的端的页面嵌本机数据）放开 CORS；API key 走 token，不碰 cookie
        hdr(b"Access-Control-Allow-Origin", b"*"),
        hdr(b"Access-Control-Allow-Methods", b"GET, OPTIONS"),
        hdr(b"Access-Control-Allow-Headers", b"Authorization, Content-Type, X-Token"),
    ] {
        resp = resp.with_header(h);
    }
    let _ = req.respond(resp);
}

/// 静态文件服务：path 是 URL 路径（已去 query）；/ → index.html；
/// 目录/不存在 → index.html（SPA 路由）；文件 → 原样。canonicalize 防穿越。
fn serve_static(web_dir: &Path, url_path: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    use tiny_http::Header;
    let rel = if url_path == "/" {
        "index.html"
    } else {
        url_path.trim_start_matches('/')
    };
    // 防目录穿越（web_dir 在 serve 时已 canonicalize）
    if rel.split('/').any(|s| s == "..") {
        return json_resp(
            StatusCode(400),
            json!({ "error": "非法路径（.. 穿越）" }),
        );
    }
    // 目标文件：rel 存在且是文件 → 它；否则回退 index.html（SPA）
    let candidate = web_dir.join(rel);
    let file = if candidate.is_file() {
        candidate
    } else {
        web_dir.join("index.html")
    };
    let content = match std::fs::read(&file) {
        Ok(c) => c,
        Err(_) => {
            return json_resp(StatusCode(404), json!({ "error": format!("静态文件不存在: {url_path}（--web-dir 指向 {web_dir:?}）") }));
        }
    };
    let mime = mime_of(&file);
    let mut resp = Response::from_data(content).with_status_code(StatusCode(200));
    resp = resp.with_header(Header::from_bytes(b"Content-Type", mime.as_bytes()).expect("静态 mime 字面量不应失败"));
    // SPA 资源禁缓存由浏览器默认；给 index.html 一个 no-store，确保拿最新路由
    if file.file_name().and_then(|n| n.to_str()) == Some("index.html") {
        resp = resp.with_header(Header::from_bytes(b"Cache-Control", b"no-store").expect("静态头字面量不应失败"));
    }
    resp
}

fn json_resp(status: StatusCode, v: Value) -> Response<std::io::Cursor<Vec<u8>>> {
    let mut resp = Response::from_string(v.to_string()).with_status_code(status);
    resp = resp
        .with_header(Header::from_bytes(b"Content-Type", b"application/json; charset=utf-8").expect("字面量"))
        .with_header(Header::from_bytes(b"Access-Control-Allow-Origin", b"*").expect("字面量"));
    resp
}

fn mime_of(p: &Path) -> &'static str {
    match p.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "map" => "application/json",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}
/// token 配了 → 必须带对；没配 → 开放（启动期已保证只监听回环）
fn authorized(headers: &[Header], query: &str, token: Option<&str>) -> bool {
    let want = match token {
        Some(t) => t,
        None => return true,
    };
    let got = headers
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case("authorization"))
        .and_then(|h| h.value.as_str().strip_prefix("Bearer "))
        .map(str::to_owned)
        .or_else(|| param(query, "token"))
        .filter(|t| !t.is_empty());
    got.as_deref().is_some_and(|g| const_eq(g, want))
}

/// 定长 XOR 比较，避免 token 的时序侧信道
fn const_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc ^ (x ^ y))
        == 0
}

fn unauthorized() -> (StatusCode, Value) {
    (
        StatusCode(401),
        json!({ "error": "unauthorized（带 token: Authorization: Bearer <tok> 或 ?token=<tok>）" }),
    )
}

// ---------- 端点 ----------

fn now_ts() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn api_health(token: Option<&str>) -> (StatusCode, Value) {
    use serde_json::Value as V;
    let now = now_ts();
    let dbp = db::db_path().map(|p| p.display().to_string()).unwrap_or_default();
    // 数据新鲜度：最新一条 log 采集的时间戳
    let (latest_ts, n) = db::open()
        .ok()
        .and_then(|c| {
            c.query_row("SELECT COALESCE(MAX(ts), 0), COUNT(*) FROM traffic", [], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            })
            .ok()
        })
        .unwrap_or((0, 0));
    (
        StatusCode(200),
        json!({
            "ok": true,
            "app": "procnet",
            "version": env!("CARGO_PKG_VERSION"),
            "auth": if token.is_some() { "token-required" } else { "open-loopback" },
            "db": dbp,
            "now": now,
            "latest_ts": latest_ts,
            "latest_age_sec": if latest_ts == 0 { V::Null } else { V::from(now - latest_ts) },
            "traffic_rows": n,
        }),
    )
}

fn param(query: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    query.split('&').find_map(|kv| kv.strip_prefix(&prefix).map(percent_decode))
}

fn percent_decode(v: &str) -> String {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(c) = u8::from_str_radix(&v[i + 1..i + 3], 16) {
                out.push(c);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn param_i64(query: &str, key: &str, default: i64, lo: i64, hi: i64) -> i64 {
    param(query, key)
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
        .clamp(lo, hi)
}

/// /api/traffic?since=<sec>&pid=<tgid>
fn api_traffic(query: &str) -> (StatusCode, Value) {
    let since = param_i64(query, "since", 3600, 1, MAX_SINCE);
    let pid = param_i64(query, "pid", 0, 0, u32::MAX as i64) as u32;
    match db::open().and_then(|conn| db::query_process(&conn, now_ts() - since, pid)) {
        Ok(rows) => {
            let mut rows: Vec<(u32, String, i64, i64)> = rows;
            rows.sort_by_key(|r| -(r.2 + r.3));
            let body = json!({
                "since_sec": since,
                "pid": pid,
                "now": now_ts(),
                "rows": rows
                    .iter()
                    .map(|(tgid, comm, tx, rx)| {
                        let total = tx + rx;
                        json!({
                            "pid": tgid,
                            "comm": comm,
                            "tx_bytes": *tx,
                            "rx_bytes": *rx,
                            "total_bytes": total,
                            "tx_human": fmt::fmt_bytes(*tx as u64),
                            "rx_human": fmt::fmt_bytes(*rx as u64),
                            "total_human": fmt::fmt_bytes(total as u64),
                        })
                    })
                    .collect::<Vec<_>>(),
            });
            (StatusCode(200), body)
        }
        Err(e) => (
            StatusCode(500),
            json!({ "error": format!("读 SQLite 失败: {e}") }),
        ),
    }
}

/// /api/peers?since=<sec>&pid=<tgid>&top=<n>&asn=<0|1>
fn api_peers(query: &str) -> (StatusCode, Value) {
    let since = param_i64(query, "since", 3600, 1, MAX_SINCE);
    let pid = param_i64(query, "pid", 0, 0, u32::MAX as i64) as u32;
    let top = param_i64(query, "top", 20, 1, 200) as usize;
    let with_asn = param(query, "asn").map(|v| v != "0").unwrap_or(true);

    match db::open().and_then(|conn| {
        let rows = db::query_peers(&conn, now_ts() - since, pid, top)?;

        // 本地 ASN 缓存富化（不发起网络请求）
        let asn_map: HashMap<String, Value> = if with_asn {
            let mut ips: Vec<String> = Vec::new();
            for r in &rows {
                let (ip, _) = split_peer(&r.2);
                if !fmt::is_private(&ip) {
                    ips.push(ip);
                }
            }
            let ips: Vec<String> = ips.into_iter().collect::<std::collections::HashSet<_>>().into_iter().collect();
            db::get_asn(&conn, &ips)?
                .into_iter()
                .filter_map(|(ip, info, source, fetched, _)| {
                    info.map(|a| {
                        (
                            ip,
                            json!({
                                "asn": a.asn,
                                "org": a.org,
                                "cc": a.cc,
                                "source": source,
                                "fetched": fetched,
                            }),
                        )
                    })
                })
                .collect()
        } else {
            HashMap::new()
        };

        let body = json!({
            "since_sec": since,
            "pid": pid,
            "top": top,
            "now": now_ts(),
            "rows": rows
                .iter()
                .map(|(tgid, comm, peer, tx, rx)| {
                    let (ip, port) = split_peer(peer);
                    let total = tx + rx;
                    json!({
                        "pid": tgid,
                        "comm": comm,
                        "peer": peer,
                        "ip": ip,
                        "port": port,
                        "asn": asn_map.get(&ip).cloned(),
                        "tx_bytes": *tx,
                        "rx_bytes": *rx,
                        "total_bytes": total,
                        "tx_human": fmt::fmt_bytes(*tx as u64),
                        "rx_human": fmt::fmt_bytes(*rx as u64),
                        "total_human": fmt::fmt_bytes(total as u64),
                    })
                })
                .collect::<Vec<_>>(),
        });
        Ok(body)
    }) {
        Ok(body) => (StatusCode(200), body),
        Err(e) => (
            StatusCode(500),
            json!({ "error": format!("读 SQLite 失败: {e}") }),
        ),
    }
}

/// "ip:port" 拆分。v4 精确；v6 启发式（前缀可解析为合法 IP 才算拆对了）
fn split_peer(peer: &str) -> (String, Option<u16>) {
    if let Some((pre, post)) = peer.rsplit_once(':') {
        if let Ok(p) = post.parse::<u16>() {
            if pre.parse::<std::net::Ipv4Addr>().is_ok()
                || pre.parse::<std::net::Ipv6Addr>().is_ok()
            {
                return (pre.to_string(), Some(p));
            }
        }
    }
    (peer.to_string(), None)
}

/// /api/asn?ip=a,b,c —— 走完整降级链（缓存优先，私网本地过滤绝不外发）
fn api_asn(query: &str) -> (StatusCode, Value) {
    let ipq = match param(query, "ip") {
        Some(v) if !v.trim().is_empty() => v,
        _ => {
            return (
                StatusCode(400),
                json!({ "error": "缺少 ?ip=<a,b,c>（逗号分隔，可多个）" }),
            )
        }
    };
    let ips: Vec<String> = ipq
        .split(',')
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if ips.is_empty() {
        return (StatusCode(400), json!({ "error": "ip 列表为空" }));
    }

    // 私网/保留/解析不了的本地过滤（与 CLI asn 模式一致，绝不外发）
    let mut out_rows: Vec<Value> = Vec::new();
    let mut public: Vec<String> = Vec::new();
    for ip in &ips {
        let norm = ip.strip_prefix("::ffff:").unwrap_or(ip.as_str()).to_string();
        if norm.is_empty() || norm == "0.0.0.0" || norm == "::" || fmt::is_private(&norm) {
            out_rows.push(json!({ "ip": ip, "private": true, "asn": null, "note": "内网/保留（本地过滤，不外发）" }));
            continue;
        }
        public.push(norm);
    }
    let (map, src) = ipintel::resolve_with_source(&public);
    for ip in &public {
        let info = map.get(ip).cloned().flatten();
        let source = src.get(ip).cloned().unwrap_or_default();
        out_rows.push(json!({
            "ip": ip,
            "private": false,
            "asn": info.as_ref().map(|a| json!({ "asn": a.asn, "org": a.org, "cc": a.cc })),
            "source": source,
        }));
    }
    (StatusCode(200), json!({ "rows": out_rows }))
}

// ---------- token ----------

pub fn token_cmd(args: &[String]) -> Result<()> {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("new");
    match sub {
        "new" => {
            let tok = gen_token()?;
            config::set_api_token(&tok)?;
            println!(
                "新 token 已写入本地 SQLite（meta 表）{}:",
                db::db_path()?.display()
            );
            println!("{tok}");
            println!();
            println!(
                "其他端调用示例:\n  curl -H 'Authorization: Bearer {tok}' http://<本机IP>:8787/api/health"
            );
            Ok(())
        }
        "show" => match config::api_token()? {
            Some(t) => {
                println!("{t}");
                Ok(())
            }
            None => bail!("尚未生成 token（先: procnet api token new）"),
        },
        "revoke" | "delete" => {
            config::clear_api_token()?;
            println!("token 已删除（本机回环开放模式恢复）");
            Ok(())
        }
        "-h" | "help" => {
            usage_api();
            Ok(())
        }
        other => bail!("token 子命令: new / show / delete（revoke 同 delete；得到: {other}）"),
    }
}

/// 32 字节 /dev/urandom → 64 位 hex
fn gen_token() -> Result<String> {
    let mut f = std::fs::File::open("/dev/urandom")
        .with_context(|| "打开 /dev/urandom 失败（token 熵源）")?;
    let mut buf = [0u8; 32];
    f.read_exact(&mut buf).with_context(|| "读 /dev/urandom 失败")?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

pub fn usage_api() {
    println!("procnet api — 本地 JSON API + token 鉴权");
    println!();
    println!("用法:");
    println!("  procnet api serve [--listen 127.0.0.1:8787] [--token <tok>] [--web-dir <dir>]");
    println!("      启动 API（数据源: log 采集的 SQLite；serve 本身不需 root）");
    println!("      默认仅回环开放；监听非本机地址必须有 token");
    println!("      --web-dir: 服务已构建的 Web UI（web/dist）到非 /api 路径，含 SPA 回退");
    println!("  procnet api token new     生成 token 存本地 SQLite（meta 表）并打印一次");
    println!("  procnet api token show    查看当前 token");
    println!("  procnet api token delete  删除 token（revoke 同义）");
    println!("  顶层别名: procnet token [new|show|delete]");
    println!();
    println!("端点（GET, JSON；配了 token 时需 Authorization: Bearer <tok> 或 ?token=<tok>）:");
    println!("  /api/health                              服务状态 + 数据新鲜度");
    println!("  /api/traffic?since=<sec>&pid=<tgid>      窗口内每进程流量（默认 since=3600）");
    println!("  /api/peers?since=<sec>&pid=<tgid>&top=<n>&asn=<0|1>");
    println!("                                           进程×对端 top N，附本地 ASN 缓存（默认 top=20）");
    println!("  /api/asn?ip=<a,b,c>                      IP 归属（缓存→在线降级链；私网本地过滤）");
}
