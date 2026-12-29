<div align="center">

**中文** &nbsp;|&nbsp; [English](./README.md)

</div>

# procnet-rs

## 简介

按 **进程 × 目的 IP** 统计网络流量的工具（Rust/aya 实现）。

在 TCP/UDP 收发与 connect 系统调用上挂载 9 个 kprobe/kretprobe 探针，内核 BPF map 按进程以及按「进程 × 对端」聚合字节数，用户态 CLI 渲染成表格。ASN 归属数据来自 ip-api.com 批量 API，带 7 天本地缓存，无需下载 105 MB 数据库。

## 实现

- 内核侧：纯 Rust（aya-ebpf，nightly + bpf-linker）
- 用户态：Rust（aya 0.16）
- ASN 数据：ip-api.com API + 7 天缓存
- 聚合粒度：tgid（按进程聚合，多线程进程只占一行）

构建只需 Rust 工具链：`cli/build.rs` 用 nightly + bpf-linker 编译 eBPF 对象并嵌入二进制，生成单文件产物。

## 构建

依赖：rustup（含 stable 与 nightly，nightly 需带 `rust-src` 组件）以及 bpf-linker。

    cargo build --release -p procnet    # 或 make release

产物：`target/release/procnet`（单文件，内嵌 eBPF，约 7.4 MB）。

## 用法

    sudo ./procnet snap [秒]          # 每进程累计统计（默认 5 秒）
    sudo ./procnet peers [秒]         # 每进程 × 目的 IP:端口 + ASN 归属（默认 5 秒）
    sudo ./procnet watch              # 每 2 秒增量刷新（Ctrl-C 退出）
    ./procnet iface [秒]              # 按网卡流量，读 /proc/net/dev（无需 root）
    ./procnet asn <ip>...             # 单次 IP→ASN 查询（无需 root）
    ./procnet whois <ip>...           # 单 IP 深查，走多源降级链
    ./procnet config set <源> <key>   # 保存 ipinfo/iplocate/ipip/ipfo 的 API key
    ./procnet config list|rm <源>|test <源>
    sudo ./procnet log [间隔秒] [持续秒]  # 周期采集 eBPF 增量并写入 SQLite
    ./procnet query [--pid N] [--last N] [--by peer|total] [--top N]

输出列：PID COMM DST TX RX ASN/归属。

## ASN / IP 信息查询

Linux 下的 `peers` 通过 ip-api.com 批量 API（`core/asn.rs`）解析地址，结果保存在 7 天 JSON 缓存（`~/.cache/procnet/asn-cache.json`）中。`asn`、`whois` 与 macOS 后端走多源降级链（`core/ipintel.rs`），先查本地 SQLite 缓存：

    1. SQLite asn_cache（TTL 7 天）——未过期条目直接使用；过期条目仍会返回，但带有过期标记
    2. 批量：ip-api.com/batch（免费，主力来源，单次 ≤100 个 IP）
    3. 单 IP 兜底查询，按 key 可用情况决定顺序（通过 procnet config 配置）：
       iplocate（有 key 走批量，无 key 走单次全字段查询）、ipinfo（token，全字段）、
       RIPEstat network-info（支持 IPv6，稳定）、ipip（token，国内高精度）、
       ipfo（key，完整 WHOIS）、ip138（无 key，国内兜底）

- API key 用 `procnet config set <源> <key>` 设置，保存在平台配置目录（Linux `~/.config/procnet/config.toml`，macOS `~/Library/Application Support/procnet/config.toml`，权限 600）。`config list` 只显示脱敏值。
- 私网/保留地址在本地过滤，绝不发送给任何 API（IPv4：10/8、172.16/12、192.168/16、100.64/10、169.254/16、198.18/16、127/8、0/8、224/4；IPv6：::、::1、fc00::/7、fe80::/10、ff00::/8）。
- 缓存条目 7 天后过期，过期前不会重复查询。
- ip-api.com 免费档限制：45 请求/分钟，单次 ≤100 个 IP；分批查询时批间隔 1.4 秒。
- API 失败或超时（20 秒硬限时）时回退到过期缓存；若无缓存则显示 `-`。
- 注意：部分网络运营商会间歇性劫持 ip-api.com（返回 HTML 拦截页而非 JSON）；缓存与降级链可覆盖这种情况。RIPE Stat（HTTPS、支持 IPv6）可作为稳定替代方案。

## 已知行为

- sock 读取失败（stash 未命中）时会记录一行 family=0，显示为 `0.0.0.0:0 / 未连接`。这与未连接的 IPv4 行相同，因此可能出现两行看起来一样的结果。
- `watch` 的增量是「本周期相对上一周期」的差值；进程退出后，其条目自然消失。

## 目录结构

    types/    内核/用户态共享的 map 键值类型（no_std，可选 aya Pod）
    ebpf/     内核侧探针（独立 workspace：nightly + bpfel-unknown-none）
    core/     用户态共享逻辑（ASN API、格式化、私网过滤；Linux/macOS 共用）
    cli/      Linux 命令行入口（build.rs 构建并嵌入 eBPF 对象）
    mac/      macOS 命令行入口（nettop 采集后端）

## macOS 支持

macOS 后端位于 `mac/`（二进制 `procnet-mac`），复用 `core/` 的格式化与 ASN 逻辑。流量采集使用系统自带的 `nettop`（两次 `-L` CSV 采样后做差值），无需额外依赖：

    # 在 Mac 上构建（需 Xcode CLT + Rust 工具链）
    cargo build --release -p procnet-mac
    ./target/release/procnet-mac snap 5     # 每进程流量
    ./target/release/procnet-mac peers 5    # 每进程 × 对端 + ASN
    ./target/release/procnet-mac watch      # 周期增量
    ./target/release/procnet-mac asn 1.1.1.1

与 Linux 版的差异：

- 非 root 仅能看到当前用户进程的流量（nettop 限制）；查看全系统数据需用 `sudo`。
- 无 CONNS 列（nettop 不提供连接计数）。
- 暂无 `iface` 模式；后续可用 `netstat -ib` 解析补上。
- ASN 缓存、格式化与私网过滤（含 198.18/16 TUN 段）与 Linux 一致。
