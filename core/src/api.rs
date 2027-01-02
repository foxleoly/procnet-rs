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
            other => bail!(
                "未知参数 {other}（serve 选项: --listen ADDR / --token TOK / --web-dir DIR / -h）"
            ),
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
    let server = Server::http(listen).map_err(|e| anyhow!(e.to_string()))?;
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
    std::thread::Builder::new()
        .name("procnet-asn".into())
        .spawn(move || {
            for (req, query) in asn_rx {
                respond_json(req, api_asn(query), cors);
            }
        })?;
    let mut health = HealthReader::default();
    for req in server.incoming_requests() {
        handle_one(
            req,
            token.as_deref(),
            web_dir.as_deref(),
            &asn_tx,
            &mut health,
        );
    }
    Ok(())
}

fn parse_listen(v: &str) -> Result<SocketAddr> {
    if v.contains(':') {
        v.parse()
            .with_context(|| format!("listen 地址无效: {v}（形如 127.0.0.1:8787 / 0.0.0.0:8787）"))
    } else {
        format!("127.0.0.1:{v}")
            .parse()
            .with_context(|| format!("端口无效: {v}"))
    }
}

// ---------- 请求处理 ----------

fn handle_one(
    req: tiny_http::Request,
    token: Option<&str>,
    web_dir: Option<&Path>,
    asn_tx: &std::sync::mpsc::SyncSender<(tiny_http::Request, AsnQuery)>,
    health: &mut HealthReader,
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
        Method::Get => {}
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
        "/api/health" => api_health(
            health,
            token,
            param(&query, "count").as_deref() != Some("0"),
        ),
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
                                respond_json(
                                    req,
                                    (StatusCode(200), json!({ "rows": parsed.rows })),
                                    token.is_some(),
                                );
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
                            respond_json(
                                req,
                                (StatusCode(200), json!({ "rows": response })),
                                token.is_some(),
                            );
                            return;
                        }
                        match asn_tx.try_send((req, parsed)) {
                            Ok(()) => {}
                            Err(
                                TrySendError::Full((req, _)) | TrySendError::Disconnected((req, _)),
                            ) => {
                                respond_json(
                                    req,
                                    (StatusCode(503), json!({"error": "ASN 服务忙，请稍后重试"})),
                                    token.is_some(),
                                );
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
    let version = if req.http_version() == &tiny_http::HTTPVersion(1, 0) {
        "1.0"
    } else {
        "1.1"
    };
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
    (
        "Access-Control-Allow-Headers",
        "Authorization, Content-Type",
    ),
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
            resp = resp.with_header(
                Header::from_bytes(name.as_bytes(), value.as_bytes()).expect("静态 header"),
            );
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
        return json_resp(StatusCode(400), json!({ "error": "非法路径（.. 穿越）" }));
    }
    // 目标文件：rel 存在且是文件 → 它；否则回退 index.html（SPA）
    let candidate = web_dir.join(rel);
    let file = if candidate.is_file() {
        candidate
    } else {
        web_dir.join("index.html")
    };
    let content = file
        .canonicalize()
        .ok()
        .filter(|path| path.starts_with(web_dir) && path.is_file())
        .and_then(|path| std::fs::read(path).ok());
    let Some(content) = content else {
        return json_resp(StatusCode(404), json!({ "error": "静态文件不存在" }));
    };
    let mime = mime_of(&file);
    let mut resp = Response::from_data(content).with_status_code(StatusCode(200));
    resp = resp.with_header(
        Header::from_bytes(b"Content-Type", mime.as_bytes()).expect("静态 mime 字面量不应失败"),
    );
    // SPA 资源禁缓存由浏览器默认；给 index.html 一个 no-store，确保拿最新路由
    if file.file_name().and_then(|n| n.to_str()) == Some("index.html") {
        resp = resp.with_header(
            Header::from_bytes(b"Cache-Control", b"no-store").expect("静态头字面量不应失败"),
        );
    }
    resp
}

fn json_resp(status: StatusCode, v: Value) -> Response<std::io::Cursor<Vec<u8>>> {
    Response::from_string(v.to_string())
        .with_status_code(status)
        .with_header(
            Header::from_bytes(b"Content-Type", b"application/json; charset=utf-8")
                .expect("字面量"),
        )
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
        .find(|h| {
            h.field
                .as_str()
                .as_str()
                .eq_ignore_ascii_case("authorization")
        })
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

// The HTTP dispatcher is single-threaded. An idle read connection can reuse its page
// and statement caches without keeping a WAL snapshot open across requests.
#[derive(Default)]
struct HealthReader {
    connection: Option<HealthConnection>,
}

struct HealthConnection {
    path: PathBuf,
    identity: (u64, u64, u32, u32, u32),
    db: rusqlite::Connection,
}

impl HealthReader {
    fn read(&mut self, path: &Path, count_rows: bool) -> Result<(i64, Option<i64>)> {
        use std::os::unix::fs::MetadataExt;
        let result = (|| {
            let meta = std::fs::metadata(path)?;
            let identity = (meta.dev(), meta.ino(), meta.mode(), meta.uid(), meta.gid());
            if let Some(open) = self
                .connection
                .as_ref()
                .filter(|open| open.path == path && open.identity == identity)
            {
                return traffic_health(&open.db, count_rows);
            }
            self.connection = None;
            let db = db::open_read_only_at(path)?;
            let result = traffic_health(&db, count_rows)?;
            self.connection = Some(HealthConnection {
                path: path.to_owned(),
                identity,
                db,
            });
            Ok(result)
        })();
        if result.is_err() {
            self.connection = None;
        }
        result
    }
}

fn api_health(
    reader: &mut HealthReader,
    token: Option<&str>,
    count_rows: bool,
) -> (StatusCode, Value) {
    use serde_json::Value as V;
    let now = now_ts();
    let result =
        db::db_path().and_then(|path| reader.read(&path, count_rows).map(|data| (path, data)));
    let Ok((path, (latest_ts, row_count))) = result else {
        return (
            StatusCode(503),
            json!({ "ok": false, "error": "SQLite 不可用" }),
        );
    };
    let mut body = json!({
        "ok": true,
        "app": "procnet",
        "version": crate::VERSION,
        "auth": if token.is_some() { "token-required" } else { "open-loopback" },
        "db": path.display().to_string(),
        "now": now,
        "latest_ts": latest_ts,
        "latest_age_sec": if latest_ts == 0 { V::Null } else { V::from(now.saturating_sub(latest_ts)) },
    });
    if let Some(count) = row_count {
        body["traffic_rows"] = V::from(count);
    }
    (StatusCode(200), body)
}

fn traffic_health(conn: &rusqlite::Connection, count_rows: bool) -> Result<(i64, Option<i64>)> {
    // Keep the aggregates in one snapshot and let SQLite skip the COUNT for dashboard polling.
    let mut stmt = conn.prepare_cached(
        "SELECT (SELECT COALESCE(MAX(ts), 0) FROM traffic),
                CASE WHEN ?1 THEN (SELECT COUNT(*) FROM traffic) END",
    )?;
    Ok(stmt.query_row([count_rows], |row| Ok((row.get(0)?, row.get(1)?)))?)
}

fn param(query: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    query
        .split('&')
        .find_map(|kv| kv.strip_prefix(&prefix).map(percent_decode))
}

fn percent_decode(v: &str) -> String {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Some(c) = std::str::from_utf8(&b[i + 1..i + 3])
                .ok()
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
            let body = json!({
                "since_sec": since,
                "pid": pid,
                "now": now_ts(),
                "rows": rows
                    .iter()
                    .map(|(tgid, comm, tx, rx)| {
                        let total = i128::from(*tx) + i128::from(*rx);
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
                        // 未观测到访问目标时，请求目标即 socket 对端 IP
                        None => (ip.parse::<std::net::IpAddr>().is_ok().then_some(ip.as_str()), None),
                        domain => (None, domain),
                    };
                    let total = i128::from(row.tx) + i128::from(row.rx);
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
            let rows: Vec<_> = rows
                .into_iter()
                .take(5)
                .map(|(ip, bytes)| json!({ "ip": ip.to_string(), "total_bytes": bytes }))
                .collect();
            (
                StatusCode(200),
                json!({ "total_bytes": total_bytes, "rows": rows }),
            )
        }
        Err(e) => (
            StatusCode(500),
            json!({ "error": format!("读 SQLite 失败: {e}") }),
        ),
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
        let norm = ip
            .strip_prefix("::ffff:")
            .unwrap_or(ip.as_str())
            .to_string();
        if norm.is_empty() || norm == "0.0.0.0" || norm == "::" || fmt::is_private(&norm) {
            out_rows.push(json!({ "ip": ip, "private": true, "asn": null, "note": "内网/保留（本地过滤，不外发）" }));
            continue;
        }
        public.push(norm);
    }
    let mut seen = std::collections::HashSet::new();
    public.retain(|ip| seen.insert(ip.clone()));
    Ok(AsnQuery {
        rows: out_rows,
        public,
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(15),
    })
}

fn cached_asn_rows(ips: &[String]) -> Option<Vec<Value>> {
    let conn = db::open_read_only().ok()?;
    conn.busy_timeout(std::time::Duration::ZERO).ok()?;
    db::get_asn(&conn, ips)
        .ok()?
        .into_iter()
        .map(|(ip, info, source, _, stale)| match info {
            Some(info) if !stale => Some(asn_row(&ip, Some(&info), &format!("local({source})"))),
            _ => None,
        })
        .collect()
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
    let AsnQuery {
        mut rows,
        public,
        deadline,
    } = query;
    if std::time::Instant::now() >= deadline {
        return (StatusCode(503), json!({ "error": "ASN 查询已超时" }));
    }
    let (map, src) = ipintel::resolve_until(&public, deadline);
    for ip in &public {
        rows.push(asn_row(
            ip,
            map.get(ip).and_then(Option::as_ref),
            src.get(ip).map_or("", String::as_str),
        ));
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
    f.read_exact(&mut buf)
        .with_context(|| "读 /dev/urandom 失败")?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod tests {
    use super::{
        authorized, const_eq, handle_one, parse_asn, percent_decode, traffic_health, HealthReader,
    };
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;
    use tiny_http::Header;

    #[test]
    fn traffic_health_counts_all_rows_and_reports_the_latest_timestamp() -> anyhow::Result<()> {
        let conn = rusqlite::Connection::open_in_memory()?;
        crate::db::create_tables(&conn)?;
        assert_eq!(traffic_health(&conn, true)?, (0, Some(0)));
        assert_eq!(traffic_health(&conn, false)?, (0, None));
        let mut latest = i64::MIN;
        for (index, ts) in [i64::MIN, -1, 0, 100, 100, 99, i64::MAX]
            .into_iter()
            .enumerate()
        {
            conn.execute(
                "INSERT INTO traffic (ts, tgid, comm) VALUES (?1, ?2, 'fixture')",
                (ts, index),
            )?;
            latest = latest.max(ts);
            assert_eq!(
                traffic_health(&conn, true)?,
                (latest, Some(index as i64 + 1))
            );
            assert_eq!(traffic_health(&conn, false)?, (latest, None));
        }
        Ok(())
    }

    #[test]
    fn health_reuse_observes_wal_commits_and_database_replacement() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.db");
        let replacement = directory.path().join("replacement.db");
        let writer = rusqlite::Connection::open(&path)?;
        writer.pragma_update(None, "journal_mode", "WAL")?;
        crate::db::create_tables(&writer)?;
        let mut health = HealthReader::default();
        assert_eq!(health.read(&path, false)?, (0, None));
        writer.execute_batch(
            "BEGIN IMMEDIATE; INSERT INTO traffic (ts, tgid, comm) VALUES (42, 1, 'fixture');",
        )?;
        assert_eq!(health.read(&path, false)?, (0, None));
        writer.execute_batch("COMMIT")?;
        assert_eq!(health.read(&path, true)?, (42, Some(1)));
        drop(writer);
        health.connection = None;

        let old = rusqlite::Connection::open(&path)?;
        old.pragma_update(None, "journal_mode", "DELETE")?;
        drop(old);
        assert_eq!(health.read(&path, false)?, (42, None));
        let new = rusqlite::Connection::open(&replacement)?;
        crate::db::create_tables(&new)?;
        new.execute(
            "INSERT INTO traffic (ts, tgid, comm) VALUES (60, 1, 'fixture')",
            [],
        )?;
        drop(new);
        std::fs::rename(&replacement, &path)?;
        assert_eq!(health.read(&path, false)?, (60, None));
        std::fs::remove_file(&path)?;
        assert!(health.read(&path, false).is_err());
        assert!(health.connection.is_none());
        Ok(())
    }

    #[test]
    fn asn_bounds_are_applied_before_lookup_and_deduplication() {
        let addresses = [
            "1.1.1.1",
            "::FFFF:1.1.1.1",
            "192.168.0.1",
            "fd00::1",
            "2001:db8::1",
            "invalid",
        ];
        for count in 0..=52 {
            let ips = addresses
                .into_iter()
                .cycle()
                .take(count)
                .collect::<Vec<_>>()
                .join(",");
            match parse_asn(&format!("ip={ips}")) {
                Ok(query) => {
                    assert!((1..=50).contains(&count));
                    assert_eq!(query.public, ["1.1.1.1"]);
                    assert_eq!(
                        query.rows.len(),
                        (0..count)
                            .filter(|index| index % addresses.len() >= 2)
                            .count()
                    );
                    assert!(query.rows.iter().all(|row| row["private"] == true));
                }
                Err((status, _)) => {
                    assert!(count == 0 || count > 50);
                    assert_eq!(status.0, 400);
                }
            }
        }
    }

    #[test]
    fn asn_parser_filters_iana_non_global_ipv6_before_online_lookup() {
        let query = parse_asn("ip=64:ff9b:1::1,100::1,100:0:0:1::1,2001:2::1,3fff::1,5f00::1,2001:1::1,2001:3::1,2001:4:112::1,2001:20::1,2001:30::1,64:ff9b::1").unwrap();
        assert_eq!(
            query.public,
            [
                "2001:1::1",
                "2001:3::1",
                "2001:4:112::1",
                "2001:20::1",
                "2001:30::1",
                "64:ff9b::1",
            ]
        );
        assert_eq!(query.rows.len(), 6);
        assert!(query.rows.iter().all(|row| row["private"] == true));
    }
    #[test]
    fn http_contract_for_static_content_auth_and_preflight() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let web = temp.path().join("web");
        std::fs::create_dir(&web)?;
        let web = web.canonicalize()?;
        std::fs::write(web.join("index.html"), "dashboard")?;
        let outside = temp.path().join("fixture.txt");
        std::fs::write(&outside, "outside the web root")?;
        std::os::unix::fs::symlink(outside, web.join("fixture.txt"))?;
        let server = tiny_http::Server::http("127.0.0.1:0")
            .map_err(|err| anyhow::anyhow!(err.to_string()))?;
        let address = server.server_addr().to_ip().unwrap();
        let cases = [
            ("GET /peers", None, "", 200, false, "dashboard"),
            ("HEAD /peers", None, "", 200, false, ""),
            ("GET /fixture.txt", None, "", 404, false, ""),
            ("POST /peers", Some("fixture-token"), "", 405, false, ""),
            ("OPTIONS /api/peers", None, "", 204, false, ""),
            (
                "OPTIONS /api/peers",
                Some("fixture-token"),
                "",
                204,
                true,
                "",
            ),
            ("GET /api/asn", Some("fixture-token"), "", 401, true, ""),
            (
                "GET /api/asn?ip=192.168.0.1",
                Some("fixture-token"),
                "Authorization: bEaReR fixture-token\r\n",
                200,
                true,
                "",
            ),
        ];
        std::thread::scope(|scope| -> anyhow::Result<()> {
            let worker = scope.spawn(|| -> anyhow::Result<()> {
                let (tx, _rx) = std::sync::mpsc::sync_channel(0);
                let mut health = HealthReader::default();
                for (_, token, ..) in cases {
                    let request = server
                        .recv_timeout(Duration::from_secs(2))?
                        .expect("test request");
                    handle_one(request, token, Some(&web), &tx, &mut health);
                }
                Ok(())
            });
            for (request, _, extra, status, cors, expected_body) in cases {
                let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2))?;
                stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                write!(
                    stream,
                    "{request} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{extra}\r\n"
                )?;
                let mut response = String::new();
                stream.read_to_string(&mut response)?;
                let (headers, body) = response.split_once("\r\n\r\n").expect("HTTP response");
                assert!(
                    headers.starts_with(&format!("HTTP/1.1 {status} ")),
                    "{request}: {headers}"
                );
                let headers = headers.to_ascii_lowercase();
                assert_eq!(
                    headers.contains("access-control-allow-origin: *"),
                    cors,
                    "{request}"
                );
                assert!(!body.contains("outside the web root"));
                if status == 200 && request.ends_with("/peers") {
                    assert_eq!(body, expected_body);
                } else if status == 204 {
                    assert!(body.is_empty());
                    assert!(!headers.contains("content-length:"));
                } else if status == 405 {
                    assert!(headers.contains("allow: get, head"));
                }
            }
            worker.join().expect("HTTP test thread")?;
            Ok(())
        })
    }

    #[test]
    fn bearer_scheme_is_case_insensitive_but_tokens_match_exactly() {
        for scheme in ["Bearer", "bearer", "BEARER"] {
            let header = Header::from_bytes(
                b"Authorization",
                format!("{scheme} fixture-token").as_bytes(),
            )
            .unwrap();
            assert!(authorized(&[header], "", Some("fixture-token")));
        }
        let wrong_case = Header::from_bytes(b"Authorization", b"Bearer Fixture-token").unwrap();
        assert!(!authorized(&[wrong_case], "", Some("fixture-token")));
        let wrong_scheme = Header::from_bytes(b"Authorization", b"Basic fixture-token").unwrap();
        assert!(!authorized(&[wrong_scheme], "", Some("fixture-token")));
        assert!(!authorized(&[], "", Some("fixture-token")));
        assert!(authorized(
            &[],
            "token=fixture-token",
            Some("fixture-token")
        ));
        assert!(!authorized(
            &[],
            "token=fixture-token-extra",
            Some("fixture-token")
        ));
        assert!(authorized(&[], "", None));
    }

    #[test]
    fn token_comparison_requires_exact_bytes() {
        assert!(const_eq("token-ab", "token-ab"));
        assert!(!const_eq("token-ab", "token-ac"));
        assert!(!const_eq("token-ab", "token-abc"));
    }

    #[test]
    fn percent_decode_handles_utf8_and_incomplete_escapes() {
        for scalar in (0..=0x10ffff).step_by(17).filter_map(char::from_u32) {
            let mut utf8 = [0; 4];
            let text: &str = scalar.encode_utf8(&mut utf8);
            let encoded = text
                .bytes()
                .map(|byte| format!("%{byte:02X}"))
                .collect::<String>();
            assert_eq!(percent_decode(&encoded), text);
            if !scalar.is_ascii() {
                for prefix in ["%", "%A"] {
                    let malformed = format!("{prefix}{scalar}");
                    assert_eq!(percent_decode(&malformed), malformed);
                }
            }
        }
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
    println!(
        "  /api/health[?count=0]                    服务状态 + 数据新鲜度，count=0 可省略总行数"
    );
    println!("  /api/traffic?since=<sec>&pid=<tgid>      窗口内每进程流量（默认 since=3600）");
    println!(
        "  /api/peers?since=<sec>&pid=<tgid>&pid_prefix=<digits>&name=<name>&top=<n>&asn=<0|1>"
    );
    println!("                                           进程×对端 top N，附本地 ASN 缓存（默认 top=20）");
    println!("  /api/peer-ips?since=<sec>                 按 socket 对端 IP 汇总流量");
    println!("  /api/asn?ip=<a,b,c>                      IP 归属（缓存→在线降级链；私网本地过滤）");
}
