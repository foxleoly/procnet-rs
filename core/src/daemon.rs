//! Install the platform traffic collector as an OS-managed service.

use anyhow::{Context, Result, bail};
use std::path::Path;
use std::process::Command;

#[cfg(any(target_os = "linux", test))]
const LINUX_UNIT: &str = include_str!("../../deploy/systemd/procnet-log.service");
#[cfg(any(target_os = "macos", test))]
const MAC_PLIST: &str = include_str!("../../deploy/launchd/dev.procnet.mac.collector.plist");
#[cfg(target_os = "linux")]
const LINUX_SERVICE: &str = "procnet-log.service";
#[cfg(target_os = "macos")]
const MAC_LABEL: &str = "dev.procnet.mac.collector";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Install,
    Uninstall,
    Status,
}

pub fn run(action: Action) -> Result<()> {
    #[cfg(target_os = "linux")]
    return linux::run(action);

    #[cfg(target_os = "macos")]
    return macos::run(action);

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    bail!("daemon 命令仅支持 systemd Linux 和 launchd macOS")
}

fn command_output(program: &str, args: &[&str]) -> Result<std::process::Output> {
    Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("启动 {program} 失败"))
}

#[cfg(any(target_os = "macos", test))]
fn xml_escape(value: &str) -> String {
    value.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

fn ensure_success(output: std::process::Output, description: &str) -> Result<String> {
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    } else {
        bail!(
            "{description} 失败（{}）：{}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const UNIT_PATH: &str = "/etc/systemd/system/procnet-log.service";

    pub(super) fn run(action: Action) -> Result<()> {
        if action != Action::Status && unsafe { libc::geteuid() } != 0 {
            bail!("systemd 服务管理需要 root；运行: sudo procnet daemon {}", action_name(action));
        }
        match action {
            Action::Install => install(),
            Action::Uninstall => uninstall(),
            Action::Status => status(),
        }
    }

    fn install() -> Result<()> {
        let (home, uid, gid) = crate::db::sudo_account()?
            .context("请从普通用户执行 sudo procnet daemon install，以便服务使用正确的用户数据库")?;
        let user = std::env::var("SUDO_USER").context("缺少 SUDO_USER")?;
        if user.is_empty() || !user.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
            bail!("SUDO_USER 不符合安全的 Unix 账户名格式");
        }
        let binary = std::env::current_exe().context("无法定位 procnet 二进制")?;
        let unit = LINUX_UNIT
            .replace("@BINARY@", &systemd_quote(&binary.display().to_string()))
            .replace("@INTERVAL@", "2")
            .replace("@USER@", &user);
        write_root_file(Path::new(UNIT_PATH), unit.as_bytes())?;
        ensure_success(command_output("systemctl", &["daemon-reload"])?, "systemctl daemon-reload")?;
        ensure_success(command_output("systemctl", &["enable", "--now", LINUX_SERVICE])?, "启用 ProcNet collector")?;
        ensure_success(command_output("systemctl", &["restart", LINUX_SERVICE])?, "重启 ProcNet collector")?;
        println!("已安装并启动 {LINUX_SERVICE}（用户 {user}, UID {uid}, GID {gid}, 数据目录 {}）", home.display());
        Ok(())
    }

    fn uninstall() -> Result<()> {
        let _ = command_output("systemctl", &["disable", "--now", LINUX_SERVICE]);
        match std::fs::remove_file(UNIT_PATH) {
            Ok(()) => {},
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {},
            Err(err) => return Err(err).context("删除 systemd unit 失败"),
        }
        ensure_success(command_output("systemctl", &["daemon-reload"])?, "systemctl daemon-reload")?;
        println!("已卸载 {LINUX_SERVICE}");
        Ok(())
    }

    fn status() -> Result<()> {
        let output = command_output("systemctl", &["status", "--no-pager", LINUX_SERVICE])?;
        let text = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        print!("{text}");
        if !output.status.success() {
            bail!("{LINUX_SERVICE} 未运行或未安装");
        }
        Ok(())
    }

    fn write_root_file(path: &Path, bytes: &[u8]) -> Result<()> {
        let parent = path.parent().context("unit path has no parent")?;
        let mut file = tempfile::NamedTempFile::new_in(parent).context("在 systemd unit 目录创建临时文件失败")?;
        std::io::Write::write_all(&mut file, bytes)?;
        file.as_file().sync_all()?;
        file.as_file().set_permissions(std::fs::Permissions::from_mode(0o644))?;
        file.persist(path).context("安装 systemd unit 失败")?;
        Ok(())
    }

    pub(super) fn systemd_quote(value: &str) -> String {
        format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\"").replace('%', "%%").replace('$', "$$"))
    }

    fn action_name(action: Action) -> &'static str {
        match action {
            Action::Install => "install",
            Action::Uninstall => "uninstall",
            Action::Status => "status",
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    pub(super) fn run(action: Action) -> Result<()> {
        if unsafe { libc::geteuid() } == 0 {
            bail!("macOS LaunchAgent 必须以登录用户运行，不要加 sudo");
        }
        match action {
            Action::Install => install(),
            Action::Uninstall => uninstall(),
            Action::Status => status(),
        }
    }

    fn paths() -> Result<(u32, std::path::PathBuf, std::path::PathBuf)> {
        let home = dirs::home_dir().context("无法定位当前用户家目录")?;
        let uid = unsafe { libc::geteuid() };
        let launch_agents = home.join("Library/LaunchAgents");
        let plist = launch_agents.join(format!("{MAC_LABEL}.plist"));
        Ok((uid, launch_agents, plist))
    }

    fn install() -> Result<()> {
        let (uid, directory, plist) = paths()?;
        std::fs::create_dir_all(&directory)?;
        let binary = std::env::current_exe().context("无法定位 procnet-mac 二进制")?;
        let log = dirs::home_dir().context("无法定位当前用户家目录")?.join("Library/Logs/procnet-mac.log");
        std::fs::create_dir_all(log.parent().context("日志路径没有父目录")?)?;
        let rendered = MAC_PLIST
            .replace("@BINARY@", &super::xml_escape(&binary.display().to_string()))
            .replace("@LOG_PATH@", &super::xml_escape(&log.display().to_string()));
        write_user_file(&plist, rendered.as_bytes())?;
        let domain = format!("gui/{uid}");
        let service = format!("{domain}/{MAC_LABEL}");
        let _ = command_output("launchctl", &["bootout", &service]);
        ensure_success(command_output("launchctl", &["bootstrap", &domain, &plist.display().to_string()])?, "launchctl bootstrap")?;
        ensure_success(command_output("launchctl", &["kickstart", "-k", &service])?, "launchctl kickstart")?;
        println!("已安装并启动 LaunchAgent {MAC_LABEL}；日志: {}", log.display());
        Ok(())
    }

    fn uninstall() -> Result<()> {
        let (uid, _, plist) = paths()?;
        let service = format!("gui/{uid}/{MAC_LABEL}");
        let _ = command_output("launchctl", &["bootout", &service]);
        match std::fs::remove_file(&plist) {
            Ok(()) => {},
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {},
            Err(err) => return Err(err).context("删除 LaunchAgent plist 失败"),
        }
        println!("已卸载 LaunchAgent {MAC_LABEL}");
        Ok(())
    }

    fn status() -> Result<()> {
        let (uid, _, _) = paths()?;
        let service = format!("gui/{uid}/{MAC_LABEL}");
        let output = command_output("launchctl", &["print", &service])?;
        let text = ensure_success(output, "launchctl print")?;
        println!("{text}");
        Ok(())
    }

    fn write_user_file(path: &Path, bytes: &[u8]) -> Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(path.parent().context("plist path has no parent")?)?;
        std::io::Write::write_all(&mut file, bytes)?;
        file.as_file().sync_all()?;
        file.as_file().set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.persist(path).context("安装 LaunchAgent plist 失败")?;
        Ok(())
    }

}

#[cfg(test)]
mod tests {
    use super::{LINUX_UNIT, MAC_PLIST};

    #[test]
    fn service_templates_render_without_unexpanded_placeholders() {
        let unit = LINUX_UNIT
            .replace("@BINARY@", "\"/opt/procnet/bin/procnet\"")
            .replace("@INTERVAL@", "2")
            .replace("@USER@", "foxleoly");
        assert!(unit.contains("ExecStart=\"/opt/procnet/bin/procnet\" log 2 0"));
        assert!(unit.contains("Environment=SUDO_USER=foxleoly"));
        assert!(!unit.contains('@'));

        let plist = MAC_PLIST
            .replace("@BINARY@", "/Users/test/bin/procnet-mac")
            .replace("@LOG_PATH@", "/Users/test/Library/Logs/procnet-mac.log");
        assert!(plist.contains("<string>/Users/test/bin/procnet-mac</string>"));
        assert!(plist.contains("<string>collect</string>"));
        assert!(!plist.contains('@'));
        assert_eq!(super::xml_escape("A&B<\"'"), "A&amp;B&lt;&quot;&apos;");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn systemd_exec_escapes_spaces_and_specifiers() {
        assert_eq!(super::linux::systemd_quote("/opt/proc net/100%/$bin"), "\"/opt/proc net/100%%/$$bin\"");
    }
}
