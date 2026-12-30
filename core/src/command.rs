//! User-facing command handling shared by both CLI binaries.

use anyhow::{bail, Result};

use crate::config;

pub fn parse_secs(arg: Option<&String>, default: usize) -> Result<usize> {
    let Some(value) = arg else {
        return Ok(default);
    };
    let seconds = value
        .parse()
        .map_err(|_| anyhow::anyhow!("秒数无效: {value}"))?;
    if !(1..=3600).contains(&seconds) {
        bail!("秒数需在 1..=3600");
    }
    Ok(seconds)
}

pub fn config_command(
    binary: &str,
    args: &[String],
    test_source: impl FnOnce(&str) -> Result<()>,
) -> Result<()> {
    let linux = binary == "procnet";
    let sub = args.first().map(String::as_str).unwrap_or("list");
    match (sub, args) {
        ("set", [_, source, key, ..]) => {
            config::set(source, key)?;
            println!("已写入: {source}={}", config::mask(key));
        }
        ("rm", [_, source, ..]) => {
            config::rm(source)?;
            println!("已删除: {source}");
        }
        ("list", _) => {
            let entries = config::describe(&config::load()?);
            if entries.is_empty() {
                let detail = if linux {
                    "；免 key 源: ip-api/RIPEstat/iplocate(单查)/ipinfo(匿名)/ip138"
                } else {
                    ""
                };
                println!("（未配置任何源的 key{detail}）");
            }
            for (source, key) in entries {
                println!("{source:<10} {}", key.unwrap_or_default());
            }
        }
        ("test", [_, source, ..]) => test_source(source)?,
        ("set", _) => {
            let options = if linux {
                "（源: ipinfo/iplocate/ipip/ipfo）"
            } else {
                ""
            };
            bail!("用法: {binary} config set <源> <key>{options}");
        }
        ("rm" | "test", _) => bail!("用法: {binary} config {sub} <源>"),
        _ => {
            let options = if linux {
                "set / rm / list / test"
            } else {
                "set/rm/list/test"
            };
            bail!("config 子命令: {options}（得到: {sub}）");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::parse_secs;

    #[test]
    fn duration_parser_accepts_only_bounded_seconds_and_preserves_defaults() {
        assert_eq!(parse_secs(None, 2).unwrap(), 2);
        assert_eq!(parse_secs(Some(&"+1".to_string()), 2).unwrap(), 1);
        for seconds in 0..=3_620 {
            let result = parse_secs(Some(&seconds.to_string()), usize::MAX);
            assert_eq!(result.is_ok(), (1..=3_600).contains(&seconds));
            if let Ok(parsed) = result {
                assert_eq!(parsed, seconds);
            }
        }
        for malformed in ["", "-1", "1.0", "1s", " 1", "18446744073709551616"] {
            assert!(
                parse_secs(Some(&malformed.to_string()), 2).is_err(),
                "{malformed:?}"
            );
        }
    }
}
