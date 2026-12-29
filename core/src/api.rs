//! api 模式：本地 HTTP JSON API + token 鉴权。
//!
//! 数据源是 SQLite（`procnet log` 采集的增量 + ASN 缓存），所以 serve 本身
//! 不需要 root；实时 eBPF 数据不在 v1 范围。
//!
//! 端点（GET，JSON）：
//!   /api/health   服务状态 + 数据新鲜度（开放）
//!   /api/traffic  窗口内每进程流量（?since=<sec>&pid=<tgid>）
//!   /api/peers    窗口内 进程×对端 top N（?since&pid&top&asn=<0|1>，附本地 ASN 缓存）
//!   /api/peer-ips 窗口内按 socket 对端 IP 汇总流量（?since=<sec>）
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

use crate::{config, db, fmt, ipintel};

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
    let cli_token_configured = cli_token.is_some();
    let token = match cli_token {
        Some(t) if !t.trim().is_empty() => Some(t),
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

    if cli_token_configured {
        drop(db::open()?);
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
    println!("端点: /api/health /api/traffic /api/peers /api/peer-ips /api/asn    Ctrl-C 退出");
    if let Some(wd) = &web_dir {
        println!(
            "Web UI: 服务 {}（/ 下非 /api 路径 → 静态文件/SPA 回退 index.html）",
            wd.display()
        );
    }
    eprintln!("[api] 监听 {listen}，Ctrl-C 退出");

    let (asn_tx, asn_rx) = std::sync::mpsc::sync_channel::<(tiny_http::Request, AsnQuery)>(1);
    let cors = token.is_some();
    std::thread::Builder::new().name("procnet-asn".into()).spawn(move || {
        for (req, query) in asn_rx {
            respond_json(req, api_asn(query), cors);
        }
    })?;
    for req in server.incoming_requests() {
        handle_one(req, token.as_deref(), web_dir.as_deref(), &asn_tx);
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

fn handle_one(
    req: tiny_http::Request,
    token: Option<&str>,
    web_dir: Option<&Path>,
    asn_tx: &std::sync::mpsc::SyncSender<(tiny_http::Request, AsnQuery)>,
) {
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
            if matches!(req.method(), Method::Get | Method::Head) {
                let _ = req.respond(serve_static(wd, &path));
            } else {
                method_not_allowed(req, false, b"GET, HEAD");
            }
            return;
        }
    }

    match req.method() {
        Method::Options => {
            respond_preflight(req, token.is_some());
            return;
        }
        Method::Get => {},
        _ => {
            method_not_allowed(req, token.is_some(), b"GET, OPTIONS");
            return;
        }
    }
    let out = match path.as_str() {
            "/" => (
                StatusCode(404),
                json!({ "error": "not found", "hint": "API 端点在 /api/ 下: /api/health /api/traffic /api/peers /api/peer-ips /api/asn" }),
            ),
            "/api/health" => api_health(token),
            p @ ("/api/traffic" | "/api/peers" | "/api/peer-ips" | "/api/asn") => {
                if !authorized(req.headers(), &query, token) {
                    unauthorized()
                } else {
                    match p {
                        "/api/traffic" => api_traffic(&query),
                        "/api/peers" => api_peers(&query),
                        "/api/peer-ips" => api_peer_ips(&query),
                        _ => {
                            use std::sync::mpsc::TrySendError;
                            let parsed = match parse_asn(&query) {
                                Ok(parsed) if !parsed.public.is_empty() => parsed,
                                Ok(parsed) => {
                                    respond_json(req, (StatusCode(200), json!({ "rows": parsed.rows })), token.is_some());
                                    return;
                                }
                                Err(error) => {
                                    respond_json(req, error, token.is_some());
                                    return;
                                }
                            };
                            if let Some(rows) = cached_asn_rows(&parsed.public) {
                                let mut response = parsed.rows;
                                response.extend(rows);
                                respond_json(req, (StatusCode(200), json!({ "rows": response })), token.is_some());
                                return;
                            }
                            match asn_tx.try_send((req, parsed)) {
                                Ok(()) => {},
                                Err(TrySendError::Full((req, _)) | TrySendError::Disconnected((req, _))) => {
                                    respond_json(req, (StatusCode(503), json!({"error": "ASN 服务忙，请稍后重试"})), token.is_some());
                                }
                            }
                            return;
                        }
                    }
                }
            }
            _ => (
                StatusCode(404),
                json!({
                    "error": format!("端点不存在: {path}（可用: /api/health /api/traffic /api/peers /api/peer-ips /api/asn）"),
                }),
            ),
    };

    respond_json(req, out, token.is_some());
}

fn respond_preflight(req: tiny_http::Request, cors: bool) {
    // tiny_http adds Content-Length even to empty 204 responses.
    let version = if req.http_version() == &tiny_http::HTTPVersion(1, 0) { "1.0" } else { "1.1" };
    let mut writer = req.into_writer();
    let _ = (|| -> std::io::Result<()> {
        write!(writer, "HTTP/{version} 204 No Content\r\n")?;
        if cors {
            for (name, value) in CORS_HEADERS {
                writeln!(writer, "{name}: {value}\r")?;
            }
        }
        writer.write_all(b"\r\n")?;
        writer.flush()
    })();
}

const CORS_HEADERS: [(&str, &str); 3] = [
    ("Access-Control-Allow-Origin", "*"),
    ("Access-Control-Allow-Methods", "GET, OPTIONS"),
    ("Access-Control-Allow-Headers", "Authorization, Content-Type"),
];

fn method_not_allowed(req: tiny_http::Request, cors: bool, allow: &'static [u8]) {
    let response = json_resp(StatusCode(405), json!({ "error": "method not allowed" }))
        .with_header(Header::from_bytes(b"Allow", allow).expect("静态 header"));
    respond(req, response, cors);
}

fn respond_json(req: tiny_http::Request, out: (StatusCode, Value), cors: bool) {
    respond(req, json_resp(out.0, out.1), cors);
}

fn respond(req: tiny_http::Request, mut resp: Response<impl std::io::Read>, cors: bool) {
    if cors {
        for (name, value) in CORS_HEADERS {
            resp = resp.with_header(Header::from_bytes(name.as_bytes(), value.as_bytes()).expect("静态 header"));
        }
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
    let content = file.canonicalize().ok()
        .filter(|path| path.starts_with(web_dir) && path.is_file())
        .and_then(|path| std::fs::read(path).ok());
    let Some(content) = content else {
        return json_resp(StatusCode(404), json!({ "error": "静态文件不存在" }));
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
    Response::from_string(v.to_string()).with_status_code(status)
        .with_header(Header::from_bytes(b"Content-Type", b"application/json; charset=utf-8").expect("字面量"))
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
        .and_then(|h| h.value.as_str().split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
        .map(|(_, value)| value)
        .map(str::to_owned)
        .or_else(|| param(query, "token"))
        .filter(|t| !t.is_empty());
    got.as_deref().is_some_and(|g| const_eq(g, want))
}

fn const_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.as_bytes().ct_eq(b.as_bytes()).into()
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
    let Ok((latest_ts, n)) = db::open_read_only().and_then(|c| {
        Ok(c.query_row("SELECT COALESCE(MAX(ts), 0), COUNT(*) FROM traffic", [], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        })?)
    }) else {
        return (StatusCode(503), json!({ "ok": false, "error": "SQLite 不可用" }));
    };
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
            if let Some(c) = std::str::from_utf8(&b[i + 1..i + 3]).ok()
                .filter(|s| s.bytes().all(|byte| byte.is_ascii_hexdigit()))
                .and_then(|s| u8::from_str_radix(s, 16).ok())
            {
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
    match db::open_read_only().and_then(|conn| db::query_process(&conn, now_ts() - since, pid)) {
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

/// /api/peers?since=<sec>&pid=<tgid>&pid_prefix=<digits>&name=<name>&top=<n>&asn=<0|1>
fn api_peers(query: &str) -> (StatusCode, Value) {
    let since = param_i64(query, "since", 3600, 1, MAX_SINCE);
    let pid = param_i64(query, "pid", 0, 0, u32::MAX as i64) as u32;
    let top = param_i64(query, "top", 20, 1, 200) as usize;
    let with_asn = param(query, "asn").map(|v| v != "0").unwrap_or(true);
    let name = param(query, "name").unwrap_or_default();
    let pid_prefix = param(query, "pid_prefix").unwrap_or_default();

    match db::open_read_only().and_then(|conn| {
        let rows = db::query_peers(&conn, now_ts() - since, pid, top, name.trim(), pid_prefix.trim())?;

        // 本地 ASN 缓存富化（不发起网络请求）
        let asn_map: HashMap<String, Value> = if with_asn {
            let mut ips: Vec<String> = Vec::new();
            for r in &rows {
                let (ip, _) = split_peer(&r.peer);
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
                .map(|row| {
                    let (ip, port) = split_peer(&row.peer);
                    let (target_ip, domain) = match row.host.as_deref() {
                        Some(host) if host.parse::<std::net::IpAddr>().is_ok() => (Some(host), None),
                        domain => (None, domain),
                    };
                    let total = row.tx + row.rx;
                    json!({
                        "pid": row.pid,
                        "comm": row.comm,
                        "peer": row.peer,
                        "protocol": row.protocol,
                        "ip": ip,
                        "port": port,
                        "domain": domain,
                        "target_ip": target_ip,
                        "destination_source": row.source,
                        "asn": asn_map.get(&ip).cloned(),
                        "tx_bytes": row.tx,
                        "rx_bytes": row.rx,
                        "total_bytes": total,
                        "tx_human": fmt::fmt_bytes(row.tx as u64),
                        "rx_human": fmt::fmt_bytes(row.rx as u64),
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

fn api_peer_ips(query: &str) -> (StatusCode, Value) {
    let since = param_i64(query, "since", 3600, 1, MAX_SINCE);
    match db::open_read_only().and_then(|conn| db::query_peer_ips(&conn, now_ts() - since)) {
        Ok(rows) => {
            let total_bytes: i64 = rows.iter().map(|(_, bytes)| bytes).sum();
            let rows: Vec<_> = rows.into_iter().take(5)
                .map(|(ip, bytes)| json!({ "ip": ip.to_string(), "total_bytes": bytes }))
                .collect();
            (StatusCode(200), json!({ "total_bytes": total_bytes, "rows": rows }))
        }
        Err(e) => (StatusCode(500), json!({ "error": format!("读 SQLite 失败: {e}") })),
    }
}

fn split_peer(peer: &str) -> (String, Option<u16>) {
    match fmt::peer_address(peer) {
        Some((ip, port)) => (ip.to_string(), Some(port)),
        None => (peer.to_string(), None),
    }
}

/// /api/asn?ip=a,b,c —— 走完整降级链（缓存优先，私网本地过滤绝不外发）
struct AsnQuery {
    rows: Vec<Value>,
    public: Vec<String>,
    deadline: std::time::Instant,
}

fn parse_asn(query: &str) -> std::result::Result<AsnQuery, (StatusCode, Value)> {
    let ipq = match param(query, "ip") {
        Some(v) if !v.trim().is_empty() => v,
        _ => {
            return Err((
                StatusCode(400),
                json!({ "error": "缺少 ?ip=<a,b,c>（逗号分隔，可多个）" }),
            ))
        }
    };
    let ips: Vec<String> = ipq
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .take(51)
        .map(str::to_ascii_lowercase)
        .collect();
    if ips.len() > 50 {
        return Err((StatusCode(400), json!({ "error": "单次最多查询 50 个 IP" })));
    }
    if ips.is_empty() {
        return Err((StatusCode(400), json!({ "error": "ip 列表为空" })));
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
    let mut seen = std::collections::HashSet::new();
    public.retain(|ip| seen.insert(ip.clone()));
    Ok(AsnQuery { rows: out_rows, public, deadline: std::time::Instant::now() + std::time::Duration::from_secs(15) })
}

fn cached_asn_rows(ips: &[String]) -> Option<Vec<Value>> {
    let conn = db::open_read_only().ok()?;
    conn.busy_timeout(std::time::Duration::ZERO).ok()?;
    db::get_asn(&conn, ips).ok()?.into_iter().map(|(ip, info, source, _, stale)| {
        match info {
            Some(info) if !stale => Some(asn_row(&ip, Some(&info), &format!("local({source})"))),
            _ => None,
        }
    }).collect()
}

fn asn_row(ip: &str, info: Option<&crate::asn::AsnInfo>, source: &str) -> Value {
    json!({
        "ip": ip,
        "private": false,
        "asn": info.map(|a| json!({ "asn": a.asn, "org": a.org, "cc": a.cc })),
        "source": source,
    })
}

fn api_asn(query: AsnQuery) -> (StatusCode, Value) {
    let AsnQuery { mut rows, public, deadline } = query;
    if std::time::Instant::now() >= deadline {
        return (StatusCode(503), json!({ "error": "ASN 查询已超时" }));
    }
    let (map, src) = ipintel::resolve_until(&public, deadline);
    for ip in &public {
        rows.push(asn_row(ip, map.get(ip).and_then(Option::as_ref), src.get(ip).map_or("", String::as_str)));
    }
    (StatusCode(200), json!({ "rows": rows }))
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
pub fn gen_token() -> Result<String> {
    let mut f = std::fs::File::open("/dev/urandom")
        .with_context(|| "打开 /dev/urandom 失败（token 熵源）")?;
    let mut buf = [0u8; 32];
    f.read_exact(&mut buf).with_context(|| "读 /dev/urandom 失败")?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::{const_eq, percent_decode};

    #[test]
    fn token_comparison_requires_exact_bytes() {
        assert!(const_eq("token-ab", "token-ab"));
        assert!(!const_eq("token-ab", "token-ac"));
        assert!(!const_eq("token-ab", "token-abc"));
    }

    #[test]
    fn percent_decode_handles_utf8_and_incomplete_escapes() {
        assert_eq!(percent_decode("%E4%B8%AD"), "中");
        assert_eq!(percent_decode("%中文"), "%中文");
        assert_eq!(percent_decode("%A"), "%A");
    }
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
    println!("  /api/peers?since=<sec>&pid=<tgid>&pid_prefix=<digits>&name=<name>&top=<n>&asn=<0|1>");
    println!("                                           进程×对端 top N，附本地 ASN 缓存（默认 top=20）");
    println!("  /api/peer-ips?since=<sec>                 按 socket 对端 IP 汇总流量");
    println!("  /api/asn?ip=<a,b,c>                      IP 归属（缓存→在线降级链；私网本地过滤）");
}
