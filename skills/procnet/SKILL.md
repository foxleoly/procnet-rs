---
name: procnet
description: Install and use ProcNet on Linux or Apple Silicon macOS to collect and query network traffic by process, destination IP, port, and protocol. Use when asked which process is using the network, how much it sent or received, or how to manage a ProcNet collector.
---

# ProcNet

## Install or update

1. Check `uname -s` and `uname -m`. Look for `procnet` (Linux) or `procnet-mac` (macOS) on `PATH` and in `$HOME/.local/bin`. Reuse an existing installation and report its version without downloading an archive. For an explicit upgrade, run `<binary> update --check` followed by `<binary> update` if a newer release is available. Use steps 2–4 if a usable installation is missing, if the installed version lacks `--version` or `update` for the requested operation, or if a source build refuses to self-update. If the existing binary is outside `$HOME/.local/bin`, report the new path and check which binary `PATH` selects. For transient network or verification errors, report the failure instead of replacing the binary.
2. For a new installation, choose the artifact and executable from this table.

   | Platform | Release artifact | Executable |
   | --- | --- | --- |
   | Linux x86_64 | `procnet-linux-x86_64.tar.gz` | `procnet` |
   | Linux aarch64 | `procnet-linux-aarch64.tar.gz` | `procnet` |
   | macOS arm64 | `procnet-mac-aarch64.tar.gz` | `procnet-mac` |

3. Fetch the latest stable release metadata from `https://api.github.com/repos/foxleoly/procnet-rs/releases/latest`. Find the exact artifact under `assets` and download its `browser_download_url` into a temporary directory using HTTPS. Require a digest of the form `sha256:` followed by exactly 64 hexadecimal digits. Compare those digits, without the prefix, with `sha256sum` on Linux or `shasum -a 256` on macOS. Stop if the artifact or digest is missing, the digest is malformed, or the hashes differ.
4. Extract only the expected executable with `tar -xOzf "$archive" "$binary" > "$scratch/$binary"`. Install it with `install -m 0755 "$scratch/$binary" "$HOME/.local/bin/$binary"`. If that directory is missing, create it first. Use the full path if it is not on `PATH`, and confirm installation with `--version`.

## Collect and query

- Check the collector with `procnet daemon status` or `procnet-mac daemon status`. History is only available for periods when a collector was running.
- If asked to install persistent collection, use `sudo procnet daemon install` on a systemd Linux host or `procnet-mac daemon install` as the logged-in Mac user. Use the full installed binary path if `sudo` cannot find it. To load the upgraded executable when authorized, use `sudo systemctl restart procnet-log.service` on Linux or `launchctl kickstart -k "gui/$(id -u)/dev.procnet.mac.collector"` as the Mac user. If the install path changed, reinstall the service using the new binary so it starts from that path.
- For a one-off live sample, use `sudo procnet peers 5` on Linux or `procnet-mac peers 5` on macOS. Without `sudo`, macOS sampling is limited to the current user's processes.
- For historical traffic, use the same query arguments on either platform. Replace `1565` with the target PID and use `procnet-mac` on macOS.

  ```bash
  procnet query --pid 1565 --last 3600 --by peer --top 20
  procnet query --pid 1565 --last 3600 --by total
  ```

  `--last` is in seconds. Omit `--pid` to query across all processes. `--by peer` shows socket peers and traffic by protocol where recorded. `--by total` shows process totals. If there are no rows, check the collector and time window before concluding that the process had no traffic.
- Report socket peers as observed. A proxy's socket address is the immediate peer. Linux can also report a visible TLS SNI, HTTP Host, or CONNECT target. macOS collection currently reports socket peers without observed hostnames.
