<div align="center">

**中文** &nbsp;|&nbsp; [English](./README.md)

</div>

# procnet-rs

## 简介

按 **进程 × 目的 IP** 的网络流量记账工具（C 版 procnet 的 Rust/aya 重写版）。

在 TCP/UDP 收发与 connect 系统调用上挂 9 个 kprobe/kretprobe 探针，内核 BPF map 按进程、按「进程 × 对端」聚合字节数，用户态 CLI 渲染表格。ASN 归属走 ip-api.com 批量 API（带 7 天本地缓存），无需下载 105MB 数据库。

## 与 C 版（../procnet/）的差异

| | C 版 | Rust 版（本仓库） |
|---|---|---|
| 内核侧 | libbpf + clang/LLVM | 纯 Rust（aya-ebpf，nightly + bpf-linker） |
| 用户态 | C | Rust（aya 0.16） |
| ASN 数据 | 本地 IPLocate CSV | ip-api.com API + 7 天缓存 |
| 聚合粒度 | pid_tgid（线程级） | tgid（进程级，多线程进程不再出重复行） |

构建不再需要 clang/LLVM/libbpf，只需 Rust 工具链：cli/build.rs 自动调用 nightly + bpf-linker 编译 eBPF 对象并嵌入二进制（单文件产物）。

## 构建

依赖：rustup + stable + nightly（含 rust-src 组件）+ bpf-linker。

    cargo build --release -p procnet    # 或 make release

产物：target/release/procnet（内嵌 eBPF，单文件，约 7.4MB）。

## 用法

    sudo ./procnet snap [秒]     # 每进程累计统计（默认 5 秒）
    sudo ./procnet peers [秒]    # 每进程 × 目的IP:端口 + ASN 归属（默认 5 秒）
    sudo ./procnet watch         # 每 2 秒增量刷新（Ctrl-C 退出）
    ./procnet iface [秒]         # 按网卡流量（读 /proc/net/dev，无需 root）
    ./procnet asn <ip>...        # 单次 IP→ASN 查询（无需 root）
    ./procnet whois <ip>...      # 单 IP 深查（走多源降级链）
    ./procnet config set <源> <key>   # 保存 ipinfo/iplocate/ipip/ipfo 的 API key
    ./procnet config list|rm <源>|test <源>
    sudo ./procnet log [间隔秒] [持续秒]  # 周期采集 eBPF 增量落 SQLite（之后查询无需 root）
    ./procnet query [--pid N] [--last N] [--by peer|total] [--top N]

输出列与 C 版一致：PID COMM DST TX RX ASN/归属。

## ASN / IP 信息查询设计

所有 IP 查询走多源降级链（core/ipintel.rs），永远先查本地 SQLite 缓存：

    ① SQLite asn_cache（TTL 7 天）——命中直接用（过期也先用 + 标记）
    ② 批量：ip-api.com/batch（免费主力，≤100 IP/批）
    ③ 单查兜底，按 key 可用性排序（procnet config 配置）：
       iplocate（有 key 开批量；免 key 单查全字段）、ipinfo（token 全字段）、
       RIPEstat（IPv6/稳定）、ipip（token，国内高精度）、IPfo（key，WHOIS 全量）、
       ip138（免 key，国内兜底）

- key 用 procnet config set <源> <key> 管理，存到平台配置目录
  （Linux ~/.config/procnet/config.toml，macOS ~/Library/Application Support/procnet/，权限 600）；
  config list 只显示脱敏值
- 私网/保留地址本地过滤，绝不发给任何 API（含 10/8、172.16/12、192.168/16、100.64/10、169.254/16、198.18/16、127/8、0/8、224/4，及 IPv6 ::/::1/fc00::/7/fe80::/10/ff00::/8）
- 结果缓存 ~/.cache/procnet/asn-cache.json，TTL 7 天，过期前不重复查
- ip-api.com 免费档：45 请求/分钟、单批 ≤100 IP；多批时批间 sleep 1.4s
- API 失败或超时（20s 看门狗硬限时）回退过期缓存，再没有显示 "-"
- 注意：ip-api.com 在部分网络会被运营商劫持（返回 HTML 而非 JSON），此时自动走缓存/降级；如需稳定可换 RIPE Stat（HTTPS、支持 IPv6）作为备用源

## 已知行为

- sock 读取失败（stash 未命中）时记 family=0 的行，与 v4 未连接行同样显示 "0.0.0.0:0 / 未连接"，可能出现两行看起来一样的情况（C 版亦如此）
- watch 的增量是「本周期相对上一周期」的差值，进程退出后旧条目自然消失

## 目录结构

    types/    内核/用户态共享的 map 键值类型（no_std + 可选 aya Pod）
    ebpf/     内核侧探针（独立 workspace：nightly + bpfel-unknown-none）
    core/     用户态共享逻辑（ASN API、格式化、私网过滤；Linux/Mac 共用）
    cli/      Linux 命令行入口（build.rs 自动构建并嵌入 eBPF）
    mac/      macOS 命令行入口（nettop 采集后端）

## macOS 支持（已实现）

macOS 后端在 mac/（二进制 procnet-mac），复用 core/ 的格式化与 ASN 逻辑，采集走系统自带的 nettop（-L CSV 两次采样做差值），无需安装额外依赖：

    # 在 Mac 上构建（需 Xcode CLT + Rust toolchain）
    cargo build --release -p procnet-mac
    ./target/release/procnet-mac snap 5     # 每进程流量
    ./target/release/procnet-mac peers 5    # 每进程 × 对端 + ASN
    ./target/release/procnet-mac watch      # 周期增量
    ./target/release/procnet-mac asn 1.1.1.1

与 Linux 版的差异：

- 非 root 只能看到当前用户进程的流量（nettop 限制）；全系统数据用 sudo
- 无 CONNS 列（nettop 不提供连接计数）
- 暂无 iface 模式（可后续用 netstat -ib 解析补上）
- ASN 缓存、格式化、私网过滤（含 198.18/16 TUN 段）与 Linux 版完全一致
