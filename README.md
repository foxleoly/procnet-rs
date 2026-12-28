<div align="center">

[中文](./README_zh.md) &nbsp;|&nbsp; **English**

</div>

# procnet-rs

## Overview

A per-**process × destination-IP** network traffic accounting tool (a Rust/aya rewrite of the original C procnet).

Nine kprobe/kretprobe probes on the TCP/UDP send/recv and connect syscalls aggregate byte counts in kernel BPF maps — per process, and per (process, peer). The userspace CLI renders tables. ASN attribution comes from the ip-api.com batch API with a 7-day local cache; no 105MB database download.

## Differences from the C version (../procnet/)

| | C version | Rust version (this repo) |
|---|---|---|
| Kernel side | libbpf + clang/LLVM | Pure Rust (aya-ebpf, nightly + bpf-linker) |
| Userspace | C | Rust (aya 0.16) |
| ASN data | Local IPLocate CSV | ip-api.com API + 7-day cache |
| Aggregation key | pid_tgid (thread) | tgid (process — multi-threaded processes no longer produce duplicate rows) |

The build no longer needs clang/LLVM/libbpf, only the Rust toolchain: cli/build.rs compiles the eBPF object with nightly + bpf-linker and embeds it into the binary (single-file artifact).

## Build

Requirements: rustup + stable + nightly (with the rust-src component) + bpf-linker.

    cargo build --release -p procnet    # or: make release

Artifact: target/release/procnet (eBPF embedded, single file, ~7.4MB).

## Usage

    sudo ./procnet snap [secs]    # cumulative per-process stats (default 5s)
    sudo ./procnet peers [secs]   # per process × destination IP:port + ASN (default 5s)
    sudo ./procnet watch          # refresh deltas every 2 seconds (Ctrl-C to quit)
    ./procnet iface [secs]       # per-interface traffic (reads /proc/net/dev, no root)
    ./procnet asn <ip>...        # one-shot IP→ASN lookup (no root)
    ./procnet whois <ip>...      # deep per-IP lookup via the source fallback chain
    ./procnet config set <src> <key>   # store an API key for ipinfo/iplocate/ipip/ipfo
    ./procnet config list|rm <src>|test <src>
    sudo ./procnet log [interval] [duration]  # sample eBPF deltas into SQLite
    ./procnet query [--pid N] [--last SECS] [--by peer|total] [--top N]

Output columns match the C version: PID COMM DST TX RX ASN/owner.

## ASN / IP intelligence design

All IP lookups go through a multi-source fallback chain (core/ipintel.rs),
always checking the local SQLite cache first:

    1. SQLite asn_cache (TTL 7d) — hit → use it (stale hits used with a marker)
    2. Batch: ip-api.com/batch (free, main workhorse, ≤100 IPs/call)
    3. Single-IP fallbacks, ordered by key availability (procnet config):
       iplocate (key → batch; keyless → single), ipinfo (token → full fields),
       RIPEstat network-info (IPv6/stable), ipip (token, CN precision),
       ipfo (key, full WHOIS), ip138 (keyless, CN)

- Keys are managed with "procnet config set <source> <key>" and stored in the
  platform config dir (Linux ~/.config/procnet/config.toml, macOS
  ~/Library/Application Support/procnet/config.toml, mode 600);
  "config list" shows masked values only.
- Private/reserved addresses are filtered locally and never sent to any API
  (10/8, 172.16/12, 192.168/16, 100.64/10, 169.254/16, 198.18/16, 127/8, 0/8,
  224/4; IPv6: ::/::1, fc00::/7, fe80::/10, ff00::/8)
- Results are cached in ~/.cache/procnet/asn-cache.json, TTL 7 days; no re-query before expiry
- ip-api.com free tier: 45 req/min, ≤100 IPs per batch; batches are spaced 1.4s apart
- On API failure or timeout (20s watchdog hard limit), fall back to the stale cache; if that is missing too, show "-"
- Note: ip-api.com is intermittently hijacked by some ISPs (returns an HTML block page instead of JSON); the cache/degraded mode covers that. For a stable alternative, RIPE Stat (HTTPS, IPv6-capable) is a candidate

## Known behaviors

- When the sock read fails (stash miss), a family=0 row is recorded; it renders the same "0.0.0.0:0 / not connected" as a plain IPv4 unconnected row, so two visually identical rows may appear (same in the C version)
- watch deltas are "this cycle vs. the previous cycle"; entries for exited processes drop out naturally

## Layout

    types/    shared kernel/userspace map key/value types (no_std, optional aya Pod)
    ebpf/     kernel-side probes (standalone workspace: nightly + bpfel-unknown-none)
    core/     shared userspace logic (ASN API, formatting, private-IP filter; Linux + Mac)
    cli/      Linux CLI entry point (build.rs auto-builds and embeds the eBPF object)
    mac/      macOS CLI entry point (nettop collection backend)

## macOS support (implemented)

The macOS backend lives in mac/ (binary procnet-mac) and reuses core/'s formatting and ASN logic. Collection uses the system's built-in nettop (two -L CSV samples, deltaed), no extra dependencies:

    # Build on the Mac (needs Xcode CLT + Rust toolchain)
    cargo build --release -p procnet-mac
    ./target/release/procnet-mac snap 5     # per-process traffic
    ./target/release/procnet-mac peers 5    # per process × peer + ASN
    ./target/release/procnet-mac watch      # periodic deltas
    ./target/release/procnet-mac asn 1.1.1.1

Differences from the Linux version:

- Non-root only sees the current user's process traffic (nettop limitation); use sudo for system-wide data
- No CONNS column (nettop doesn't provide connection counts)
- No iface mode yet (a netstat -ib parser could add it later)
- ASN cache, formatting, and private filtering (including the 198.18/16 TUN range) are identical to Linux
