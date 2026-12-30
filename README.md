<div align="center">

[中文](./README_zh.md) &nbsp;|&nbsp; **English**

</div>

# procnet-rs

## Overview

A per-**process × destination IP** network traffic accounting tool written in Rust with aya.

Nine kprobe/kretprobe probes on the TCP/UDP send/recv and connect syscalls aggregate byte counts in kernel BPF maps, both per process and per (process, peer). A userspace CLI renders the results as tables. ASN attribution comes from the ip-api.com batch API with a 7-day local cache; no 105 MB database download is needed.

## Implementation

- Kernel side: pure Rust (aya-ebpf, nightly + bpf-linker)
- Userspace: Rust (aya 0.16)
- ASN data: ip-api.com API with a 7-day cache
- Aggregation key: tgid (one row per process, even for multi-threaded processes)

Building requires only the Rust toolchain: `cli/build.rs` compiles the eBPF object with nightly + bpf-linker and embeds it in the binary, producing a single file.

## Installation

### Manual installation

Download the archive for your machine from the [latest GitHub Release](https://github.com/foxleoly/procnet-rs/releases/latest). Prebuilt binaries do not require a Rust toolchain.

| Platform | Archive | Executable |
| --- | --- | --- |
| Linux x86_64 | `procnet-linux-x86_64.tar.gz` | `procnet` |
| Linux arm64 | `procnet-linux-aarch64.tar.gz` | `procnet` |
| Apple Silicon macOS | `procnet-mac-aarch64.tar.gz` | `procnet-mac` |

From the download directory, extract and install the executable. This example uses Linux x86_64. For another platform, substitute the archive and executable names from the table.

Run `sha256sum procnet-linux-x86_64.tar.gz` (macOS uses `shasum -a 256`) and compare the result with the asset's SHA-256 digest on GitHub. Continue only if they match. If Gatekeeper blocks a browser download on macOS, download the same release asset using `curl -fL -o <archive> <asset-url>` and verify its digest again before installing.

```sh
(
  set -e
  scratch=$(mktemp -d)
  trap 'rm -rf "$scratch"' EXIT
  tar -xOzf procnet-linux-x86_64.tar.gz procnet > "$scratch/procnet"
  mkdir -p "$HOME/.local/bin"
  install -m 0755 "$scratch/procnet" "$HOME/.local/bin/procnet"
  "$HOME/.local/bin/procnet" --version
)
```

Add `~/.local/bin` to `PATH` to run the executable by name.

### Agent installation

Give your agent this prompt to install ProcNet for the current user and check that it runs.

> Read https://raw.githubusercontent.com/foxleoly/procnet-rs/main/skills/procnet/SKILL.md and follow its installation instructions. Verify the checksum of any archive you download and report the installed version.

## Build

Requirements: rustup with stable and nightly (including the `rust-src` component) plus bpf-linker.

    cargo build --release -p procnet    # or: make release

Artifact: `target/release/procnet` (single file, ~7.4 MB, with the eBPF object embedded).

## Usage

    sudo ./procnet snap [secs]        # cumulative per-process stats (default 5s)
    sudo ./procnet peers [secs]       # per process × destination IP:port + ASN (default 5s)
    sudo ./procnet watch              # refresh deltas every 2 seconds (Ctrl-C to quit)
    ./procnet iface [secs]            # per-interface traffic via /proc/net/dev (no root)
    ./procnet asn <ip>...             # one-shot IP→ASN lookup (no root)
    ./procnet whois <ip>...           # deeper per-IP lookup via the fallback chain
    ./procnet config set <src> <key>  # store an API key for ipinfo/iplocate/ipip/ipfo
    ./procnet config list|rm <src>|test <src>
    sudo ./procnet log [interval] [duration]  # sample eBPF deltas into SQLite
    sudo ./procnet daemon install             # install and start the systemd collector
    ./procnet daemon status                   # show service status (no sudo required)
    sudo ./procnet daemon uninstall           # stop and remove the service
    ./procnet query [--pid N] [--last SECS] [--by peer|total] [--top N]

Output columns include PID, process, socket peer, traffic, ASN, and observed host.

On Linux, `procnet log` and `procnet peers` observe the start of outbound TCP connections with eBPF on cgroup v2, using kernel BTF to correlate the handshake with socket counters. The peer table shows TLS SNI, HTTP `Host`, and HTTP `CONNECT` targets when visible. The socket peer is the proxy address for proxied connections. A `CONNECT` target written as an IP is shown as the requested IP. If the proxy resolves a hostname, its upstream IP is only visible at the proxy. Older samples and connections with no visible hostname, such as QUIC or TLS with ECH, have no domain. Packet contents are held only in bounded capture buffers. Only the observed target and its source are written to SQLite.

## Updating

Run `procnet update` on Linux or `procnet-mac update` on Apple Silicon. Add `--check` to check without installing. The updater verifies the GitHub Release archive's SHA-256 digest and replaces the executable in its current location. The first upgrade from a release without this command requires downloading a new binary manually. A system-owned installation requires write access to its binary directory.

Restart running collectors or API processes when convenient to load the new executable. For the installed collector, use `sudo systemctl restart procnet-log.service` on Linux or `launchctl kickstart -k "gui/$(id -u)/dev.procnet.mac.collector"` on macOS.

## ASN / IP intelligence

Linux `peers` resolves addresses through the ip-api.com batch API (`core/asn.rs`) and stores results in a 7-day JSON cache at `~/.cache/procnet/asn-cache.json`. The `asn` and `whois` commands, along with the macOS backend, use the multi-source fallback chain (`core/ipintel.rs`), which checks the local SQLite cache first:

    1. SQLite asn_cache (7-day TTL) — fresh hits are used directly; stale entries are returned with a marker
    2. Batch: ip-api.com/batch (free, the main source, ≤100 IPs per request)
    3. Single-IP fallbacks, ordered by key availability (set with `procnet config`):
       iplocate (key: batch; no key: single full-field query),
       ipinfo (token: full fields), RIPEstat network-info (IPv6-capable, stable),
       ipip (token: high accuracy for CN), ipfo (key: full WHOIS),
       ip138 (no key: CN fallback)

- API keys are set with `procnet config set <source> <key>` and stored in the platform config directory (Linux `~/.config/procnet/config.toml`, macOS `~/Library/Application Support/procnet/config.toml`, mode 600). `config list` shows masked values only.
- Private and reserved addresses are filtered locally and never sent to any API (IPv4: 10/8, 172.16/12, 192.168/16, 100.64/10, 169.254/16, 198.18/16, 127/8, 0/8, 224/4; IPv6: ::, ::1, fc00::/7, fe80::/10, ff00::/8).
- Cache entries expire after 7 days and are not re-queried before expiry.
- ip-api.com free tier: 45 requests/min and ≤100 IPs per request; batches are spaced 1.4 seconds apart.
- If an API call fails or times out (20-second hard limit), fall back to the stale cache; if no cached entry exists, show `-`.
- Note: some ISPs intermittently hijack ip-api.com (returning an HTML block page instead of JSON); the cache and fallback chain cover this. RIPE Stat (HTTPS, IPv6-capable) is a candidate for a stable alternative.

## Known behavior

- If reading the socket fails (stash miss), a family=0 row is recorded and rendered as `0.0.0.0:0 / 未连接`. That output matches an unconnected IPv4 row, so two visually identical rows may appear.
- `watch` deltas compare each cycle with the previous one; entries for exited processes disappear naturally.

## Layout

    types/    kernel/userspace map key/value types (no_std, optional aya Pod)
    ebpf/     kernel-side probes (standalone workspace: nightly + bpfel-unknown-none)
    core/     shared userspace logic (ASN APIs, formatting, private-IP filter; Linux + macOS)
    cli/      Linux CLI entry point (build.rs builds and embeds the eBPF object)
    mac/      macOS CLI entry point (nettop collection backend)

## macOS support

The macOS backend lives in `mac/` (binary `procnet-mac`) and reuses `core/`'s formatting and ASN logic. Collection uses the built-in `nettop` (two `-L` CSV samples, deltaed), with no extra dependencies:

    # Build on the Mac (Xcode CLT + Rust toolchain required)
    cargo build --release -p procnet-mac
    ./target/release/procnet-mac snap 5     # per-process traffic
    ./target/release/procnet-mac peers 5    # per process × peer + ASN
    ./target/release/procnet-mac watch      # periodic deltas
    ./target/release/procnet-mac query [--pid N] [--last SECS] [--by peer|total] [--top N]
    ./target/release/procnet-mac asn 1.1.1.1

Install the per-user LaunchAgent without `sudo`:

    ./target/release/procnet-mac daemon install
    ./target/release/procnet-mac daemon status
    ./target/release/procnet-mac daemon uninstall

Linux uses the systemd unit in `deploy/systemd/`. Installation requires `sudo` and preserves the invoking user's database directory through `SUDO_USER`. macOS installs the plist from `deploy/launchd/` as a login LaunchAgent that samples traffic with `nettop`, stores it in SQLite, and serves the token-protected API on TCP 8787. Use **Add host** in the Web GUI with the Mac's address and the output of `procnet-mac token show`. macOS provides process and socket traffic. Domain observations are available from the Linux eBPF collector.

On both platforms, the collector first syncs each sample to a local `procnet.db.pending/` directory. A background thread imports the batches into SQLite and deletes each file after the transaction commits. Pending files survive a collector restart and are replayed without double counting. The queue holds up to 4,096 batches or 128 MiB. If it fills up, the collector keeps the queued files and pauses new sampling until space is available. Collection and replay work offline. The queue shares the database filesystem, so new samples still require writable local storage.

Differences from the Linux version:

- Without root, only the current user's process traffic is visible (nettop limitation); use `sudo` for system-wide data.
- No CONNS column (nettop does not provide connection counts).
- No `iface` mode; a `netstat -ib` parser could add it later.
- ASN caching, formatting, and private-address filtering (including the 198.18/16 TUN range) are identical to Linux.
