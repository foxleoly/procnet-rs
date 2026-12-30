//! Install the latest compatible GitHub Release over the running executable.

use anyhow::{bail, Result};

pub fn run(binary: &str, args: &[String]) -> Result<()> {
    let check = match args {
        [] => false,
        [flag] if flag == "--check" => true,
        [flag] if flag == "--help" || flag == "-h" => {
            println!("用法: {binary} update [--check]");
            return Ok(());
        }
        _ => bail!("用法: {binary} update [--check]"),
    };

    #[cfg(unix)]
    return unix::run(binary, check);

    #[cfg(not(unix))]
    {
        let _ = check;
        bail!("当前平台没有 ProcNet 发布包");
    }
}

#[cfg(unix)]
mod unix {
    use super::*;
    use anyhow::{ensure, Context};
    use flate2::read::GzDecoder;
    use semver::Version;
    use serde::Deserialize;
    use sha2::{Digest, Sha256};
    use std::fs::{self, File, Permissions};
    use std::io::{self, Read, Seek, Write};
    use std::os::unix::fs::{fchown, MetadataExt, PermissionsExt};
    use std::path::Path;
    use std::time::Duration;

    const REPOSITORY: &str = "foxleoly/procnet-rs";
    const ARCHIVE_LIMIT: u64 = 64 * 1024 * 1024;
    const BINARY_LIMIT: u64 = 128 * 1024 * 1024;

    #[derive(Deserialize)]
    struct Release {
        tag_name: String,
        assets: Vec<Asset>,
    }

    #[derive(Deserialize)]
    struct Asset {
        name: String,
        size: u64,
        digest: Option<String>,
    }

    pub(super) fn run(binary: &str, check: bool) -> Result<()> {
        let asset_name = match (binary, std::env::consts::OS, std::env::consts::ARCH) {
            ("procnet", "linux", "x86_64") => "procnet-linux-x86_64.tar.gz",
            ("procnet", "linux", "aarch64") => "procnet-linux-aarch64.tar.gz",
            ("procnet-mac", "macos", "aarch64") => "procnet-mac-aarch64.tar.gz",
            _ => bail!("当前平台没有 {binary} 发布包"),
        };
        if !check && option_env!("PROCNET_RELEASE_VERSION").is_none() {
            bail!("此二进制由源码构建，无法确定对应的发布版本；请先安装 GitHub Release 版本");
        }

        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .https_only(true)
                .timeout_connect(Some(Duration::from_secs(10)))
                .timeout_global(Some(Duration::from_secs(90)))
                .build(),
        );
        let mut response = agent
            .get(format!("https://api.github.com/repos/{REPOSITORY}/releases/latest"))
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", binary)
            .call()
            .context("查询 GitHub 最新发布失败")?;
        let metadata = response.body_mut().with_config().limit(1024 * 1024).read_to_string()?;
        let release: Release = serde_json::from_str(&metadata).context("解析 GitHub 发布信息失败")?;
        let tag = release.tag_name.strip_prefix('v').context("发布标签缺少 v 前缀")?;
        let latest = Version::parse(tag).context("发布标签不是有效版本号")?;
        let current = Version::parse(crate::VERSION).context("当前版本号无效")?;
        ensure!(latest.pre.is_empty(), "最新发布不是稳定版本");
        if latest <= current {
            println!("{binary} 当前版本 {current}，无需升级（最新发布 {latest}）");
            return Ok(());
        }

        let asset = release.assets.iter().find(|asset| asset.name == asset_name)
            .with_context(|| format!("{latest} 尚未提供 {asset_name}，请稍后重试"))?;
        let digest = asset.digest.as_deref().and_then(|digest| digest.strip_prefix("sha256:"))
            .filter(|digest| digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .context("发布包缺少有效的 SHA-256 摘要")?;
        ensure!((1..=ARCHIVE_LIMIT).contains(&asset.size), "发布包大小超出限制");
        if check {
            println!("{binary} 可升级：{current} → {latest}");
            return Ok(());
        }

        let path = std::env::current_exe()?.canonicalize().context("定位当前可执行文件失败")?;
        let original = File::open(&path)?;
        original.try_lock().context("无法锁定当前文件，可能已有升级正在进行")?;
        let original_meta = original.metadata()?;
        ensure!(original_meta.mode() & 0o6000 == 0, "请手动升级带 setuid/setgid 的可执行文件");
        println!("正在下载 {asset_name}（{current} → {latest}）");
        let response = agent
            .get(format!("https://github.com/{REPOSITORY}/releases/download/{}/{asset_name}", release.tag_name))
            .header("Accept-Encoding", "identity")
            .call()
            .context("下载 GitHub 发布包失败")?;
        install(&path, &original_meta, binary, response.into_body().into_reader(), asset.size, digest)?;
        println!("{binary} 已升级至 {latest}。已在运行的采集器和 API 服务会在重启后使用新版本。");
        Ok(())
    }

    fn digest_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut output = String::with_capacity(2 * bytes.len());
        for &byte in bytes {
            output.push(HEX[usize::from(byte >> 4)].into());
            output.push(HEX[usize::from(byte & 0x0f)].into());
        }
        output
    }

    fn install(
        path: &Path,
        original: &fs::Metadata,
        binary: &str,
        download: impl Read,
        size: u64,
        digest: &str,
    ) -> Result<()> {
        let mut archive_file = tempfile::tempfile().context("创建下载临时文件失败")?;
        let mut download = download.take(size + 1);
        let mut hash = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        let mut received = 0;
        loop {
            let count = download.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            received += count as u64;
            hash.update(&buffer[..count]);
            archive_file.write_all(&buffer[..count])?;
        }
        ensure!(received == size, "发布包大小与 GitHub 元数据不符");
        let actual = digest_hex(&hash.finalize());
        ensure!(actual.eq_ignore_ascii_case(digest), "发布包 SHA-256 校验失败");

        archive_file.rewind()?;
        let mut archive = tar::Archive::new(GzDecoder::new(archive_file));
        let mut entries = archive.entries()?.raw(true);
        let mut entry = entries.next().context("发布包为空")??;
        ensure!(entry.path()?.as_ref() == Path::new(binary) && entry.header().entry_type().is_file(),
            "发布包未包含预期的普通文件 {binary}");
        ensure!((1..=BINARY_LIMIT).contains(&entry.size()), "可执行文件大小超出限制");

        let parent = path.parent().context("可执行文件没有父目录")?;
        let mut staged = tempfile::NamedTempFile::new_in(parent)
            .with_context(|| format!("无法在 {} 暂存升级文件，请检查目录写权限", parent.display()))?;
        ensure!(io::copy(&mut entry, &mut staged)? == entry.size(), "可执行文件不完整");
        ensure!(entries.next().is_none(), "发布包含有额外文件");
        let staged_meta = staged.as_file().metadata()?;
        if (staged_meta.uid(), staged_meta.gid()) != (original.uid(), original.gid()) {
            fchown(staged.as_file(), Some(original.uid()), Some(original.gid()))?;
        }
        staged.as_file().set_permissions(Permissions::from_mode(original.mode() & 0o777))?;
        staged.as_file().sync_all()?;

        let current = fs::symlink_metadata(path)?;
        ensure!((current.dev(), current.ino()) == (original.dev(), original.ino()),
            "当前可执行文件已发生变化，请重新运行升级命令");
        staged.persist(path).context("原子替换可执行文件失败")?;
        File::open(parent)?.sync_all().context("可执行文件已替换，但同步安装目录失败")?;
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use flate2::{write::GzEncoder, Compression};

        fn archive(name: &str, entry_type: tar::EntryType, bytes: &[u8]) -> Result<Vec<u8>> {
            let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(entry_type);
            header.set_size(bytes.len() as u64);
            header.set_mode(0o755);
            tar.append_data(&mut header, name, bytes)?;
            Ok(tar.into_inner()?.finish()?)
        }

        #[test]
        fn replaces_executable_and_preserves_mode() -> Result<()> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("procnet");
            fs::write(&path, b"old")?;
            fs::set_permissions(&path, Permissions::from_mode(0o751))?;
            let bytes = archive("procnet", tar::EntryType::Regular, b"new")?;
            let digest = digest_hex(&Sha256::digest(&bytes));
            install(&path, &path.metadata()?, "procnet", bytes.as_slice(), bytes.len() as u64, &digest)?;
            assert_eq!(fs::read(&path)?, b"new");
            assert_eq!(path.metadata()?.mode() & 0o777, 0o751);
            Ok(())
        }

        #[test]
        fn invalid_download_preserves_installed_file() -> Result<()> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("procnet");
            fs::write(&path, b"old")?;
            let bytes = archive("procnet", tar::EntryType::Regular, b"new")?;
            let digest = digest_hex(&Sha256::digest(&bytes));
            let meta = path.metadata()?;
            assert!(install(&path, &meta, "procnet", bytes.as_slice(), bytes.len() as u64, &"0".repeat(64)).is_err());
            assert!(install(&path, &meta, "procnet", bytes.as_slice(), bytes.len() as u64 + 1, &digest).is_err());
            let wrong_entry = archive("other", tar::EntryType::Regular, b"new")?;
            let digest = digest_hex(&Sha256::digest(&wrong_entry));
            assert!(install(&path, &meta, "procnet", wrong_entry.as_slice(), wrong_entry.len() as u64, &digest).is_err());
            let symlink = archive("procnet", tar::EntryType::Symlink, b"")?;
            let digest = digest_hex(&Sha256::digest(&symlink));
            assert!(install(&path, &meta, "procnet", symlink.as_slice(), symlink.len() as u64, &digest).is_err());
            assert_eq!(fs::read(&path)?, b"old");
            assert_eq!(fs::read_dir(dir.path())?.count(), 1);
            Ok(())
        }
    }
}
