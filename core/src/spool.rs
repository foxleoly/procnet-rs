//! Local durable queue shared by the Linux and macOS collectors.

use std::ffi::CString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{BufReader, ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use rusqlite::Connection;

use crate::db::{self, PeerSample};

const MAX_FILES: usize = 4096;
const MAX_BYTES: u64 = 128 * 1024 * 1024;
const RETRY: Duration = Duration::from_secs(2);
const VERSION: u32 = 1;
const STAGING: &str = ".staging-";
const QUARANTINE: &str = ".quarantine-";

type Traffic = (u32, String, u64, u64);
type Batch = (u32, i64, Vec<Traffic>, Vec<PeerSample<String>>);

#[derive(Default)]
struct Usage {
    files: usize,
    bytes: u64,
}

impl Usage {
    fn can_add(&self, size: u64) -> bool {
        self.files < MAX_FILES && size <= MAX_BYTES.saturating_sub(self.bytes)
    }
}

struct Directory {
    path: PathBuf,
    file: File,
    owner: Option<(u32, u32)>,
    usage: Mutex<Usage>,
}

fn pending_files(path: &Path) -> Result<Vec<(String, u64)>> {
    let mut pending = Vec::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else { continue };
        if name.ends_with(".batch") {
            pending.push((name, entry.metadata()?.len()));
        }
    }
    Ok(pending)
}

pub struct SampleQueue {
    dir: Arc<Directory>,
    wake: Option<mpsc::SyncSender<()>>,
    worker: Option<JoinHandle<Result<()>>>,
}

impl SampleQueue {
    pub fn open() -> Result<Self> {
        let mut path = db::db_path()?.into_os_string();
        path.push(".pending");
        let owner = if std::env::var_os("PROCNET_DB").is_none() {
            db::sudo_account()?.map(|(_, uid, gid)| (uid, gid))
        } else {
            None
        };
        Self::start(path.into(), owner, db::open_collector)
    }

    fn start(
        path: PathBuf,
        owner: Option<(u32, u32)>,
        open_db: impl Fn() -> Result<Connection> + Send + 'static,
    ) -> Result<Self> {
        DirBuilder::new().recursive(true).mode(0o700).create(&path)?;
        let file = OpenOptions::new().read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(&path)?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(std::io::Error::last_os_error()).context("无法获取采集队列锁");
        }
        if let Some((uid, gid)) = owner {
            db::chown_root_file(&file, uid, gid)?;
        }
        if let Some(parent) = path.parent() {
            File::open(if parent.as_os_str().is_empty() { Path::new(".") } else { parent })?.sync_all()?;
        }
        // On Linux the collector can run as root inside a user's directory.
        // Resolve queue entries relative to the locked directory, even if renamed.
        #[cfg(target_os = "linux")]
        let path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with(STAGING) && entry.file_type()?.is_file() {
                fs::remove_file(entry.path())?;
            }
        }
        file.sync_all()?;
        let pending = pending_files(&path)?;
        let usage = Mutex::new(Usage { files: pending.len(), bytes: pending.iter().map(|(_, size)| size).sum() });
        let dir = Arc::new(Directory { path, file, owner, usage });
        let writer_dir = Arc::clone(&dir);
        let (wake, receiver) = mpsc::sync_channel(1);
        let worker = thread::Builder::new().name("procnet-sqlite".into())
            .spawn(move || run_writer(&writer_dir, receiver, open_db))?;
        Ok(Self { dir, wake: Some(wake), worker: Some(worker) })
    }

    pub fn enqueue(&mut self, ts: i64, traffic: &[Traffic], peers: &[PeerSample<&str>]) -> Result<()> {
        let bytes = serde_json::to_vec(&(VERSION, ts, traffic, peers))?;
        let size = bytes.len() as u64;
        ensure!(size <= MAX_BYTES, "单个采集批次超过队列容量: ts={ts}, {size} 字节");
        let wake = self.wake.as_ref().context("采集队列已关闭")?;
        loop {
            if matches!(wake.try_send(()), Err(mpsc::TrySendError::Disconnected(()))) {
                anyhow::bail!("SQLite 写入线程已退出");
            }
            if self.dir.usage.lock().unwrap().can_add(size) {
                match self.publish(ts, &bytes) {
                    Ok(()) => {
                        let _ = wake.try_send(());
                        return Ok(());
                    }
                    Err(err) if err.downcast_ref::<std::io::Error>().is_some_and(|err|
                        matches!(err.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT))) => {
                        eprintln!("[log] 采集队列磁盘空间不足，暂缓新样本: {err:#}");
                    }
                    Err(err) => return Err(err),
                }
            } else {
                eprintln!("[log] 采集队列已满，等待 SQLite 补写: ts={ts}");
            }
            thread::sleep(RETRY);
        }
    }

    fn publish(&self, ts: i64, bytes: &[u8]) -> Result<()> {
        let mut tmp = tempfile::Builder::new().prefix(STAGING).rand_bytes(16).tempfile_in(&self.dir.path)?;
        if let Some((uid, gid)) = self.dir.owner {
            db::chown_root_file(tmp.as_file(), uid, gid)?;
        }
        tmp.write_all(bytes)?;
        tmp.as_file().sync_all()?;
        #[cfg(target_os = "macos")]
        if unsafe { libc::fcntl(tmp.as_file().as_raw_fd(), libc::F_FULLFSYNC) } == -1 {
            return Err(std::io::Error::last_os_error().into());
        }
        let filename = tmp.path().file_name().unwrap().to_string_lossy();
        let id = format!("{ts:020}-{}.batch", filename.trim_start_matches(STAGING));
        let mut usage = self.dir.usage.lock().unwrap();
        tmp.persist_noclobber(self.dir.path.join(id)).map_err(|err| err.error)?;
        usage.files += 1;
        usage.bytes += bytes.len() as u64;
        // After publication a sync failure must leave the file for replay.
        self.dir.file.sync_all().map_err(|err| anyhow::anyhow!("同步已发布批次的目录失败: {err}"))
    }

    pub fn finish(mut self) -> Result<()> {
        self.stop()
    }

    fn stop(&mut self) -> Result<()> {
        self.wake.take();
        if let Some(worker) = self.worker.take() {
            worker.join().map_err(|_| anyhow::anyhow!("SQLite 写入线程异常退出"))??;
        }
        Ok(())
    }
}

impl Drop for SampleQueue {
    fn drop(&mut self) {
        if let Err(err) = self.stop() {
            eprintln!("[log] 待写批次保留在磁盘: {err:#}");
        }
    }
}

fn run_writer(
    dir: &Directory,
    receiver: mpsc::Receiver<()>,
    open_db: impl Fn() -> Result<Connection>,
) -> Result<()> {
    let mut conn = None;
    loop {
        let result = (|| -> Result<()> {
            if conn.is_none() {
                conn = Some(open_db()?);
            }
            drain(dir, conn.as_mut().unwrap())
        })();
        match result {
            Ok(()) => {
                if receiver.recv().is_err() {
                    // A final drain after observing disconnect includes the last publication.
                    return drain(dir, conn.as_mut().unwrap());
                }
            }
            Err(err) => {
                eprintln!("[log] SQLite 补写失败，保留待写批次: {err:#}");
                conn = None;
                if receiver.try_recv() == Err(mpsc::TryRecvError::Disconnected) {
                    return Err(err);
                }
                thread::sleep(RETRY);
            }
        }
    }
}

fn drain(dir: &Directory, conn: &mut Connection) -> Result<()> {
    let mut pending = {
        let usage = dir.usage.lock().unwrap();
        if usage.files == 0 {
            return Ok(());
        }
        // Finish any interrupted unlink before advancing the SQLite receipt.
        dir.file.sync_all()?;
        pending_files(&dir.path)?
    };
    let committed = db::get_meta(conn, db::COMMITTED_BATCH)?;
    // A crash can leave only the most recently committed batch on disk. Process
    // its receipt first, even if the clock moved backwards before the crash.
    pending.sort_unstable_by(|(a, _), (b, _)| {
        (committed.as_ref() != Some(a), a).cmp(&(committed.as_ref() != Some(b), b))
    });
    for (id, size) in pending {
        let path = dir.path.join(&id);
        if committed.as_ref() != Some(&id) {
            let batch = (|| -> Result<Batch> {
                let file = OpenOptions::new().read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path)
                    .with_context(|| format!("打开采集批次 {id}"))?;
                ensure!(file.metadata()?.is_file() && size <= MAX_BYTES, "无效的采集批次: {id}");
                let batch: Batch = serde_json::from_reader(BufReader::new(file.take(size)))
                    .with_context(|| format!("读取采集批次 {id}"))?;
                ensure!(batch.0 == VERSION, "不支持的采集批次版本: {}", batch.0);
                Ok(batch)
            })();
            match batch {
                Ok((_, ts, traffic, peers)) => db::write_sample(conn, &id, ts, &traffic, &peers)
                    .with_context(|| format!("提交采集批次 {id}"))?,
                Err(err) => {
                    // Filesystem failures may be temporary. Preserve the pending entry for retry.
                    if err.downcast_ref::<std::io::Error>().is_some_and(|err| err.raw_os_error() != Some(libc::ELOOP))
                        || err.downcast_ref::<serde_json::Error>().is_some_and(serde_json::Error::is_io)
                    {
                        return Err(err);
                    }
                    quarantine(dir, &id, size, &err)?;
                    continue;
                }
            }
        }
        let mut usage = dir.usage.lock().unwrap();
        fs::remove_file(path)?;
        usage.files -= 1;
        usage.bytes -= size;
        dir.file.sync_all()?;
    }
    Ok(())
}

fn quarantine(dir: &Directory, id: &str, size: u64, reason: &anyhow::Error) -> Result<()> {
    // Keep both names in the locked directory, so one directory sync makes the rename durable.
    let source = CString::new(id)?;
    let fd = dir.file.as_raw_fd();
    let mut attempt = 0_u64;
    let target = loop {
        let target = format!("{QUARANTINE}{attempt}-{id}.invalid");
        let name = CString::new(target.as_str())?;
        #[cfg(target_os = "linux")]
        let status = unsafe { libc::renameat2(fd, source.as_ptr(), fd, name.as_ptr(), libc::RENAME_NOREPLACE) };
        #[cfg(target_os = "macos")]
        let status = unsafe { libc::renameatx_np(fd, source.as_ptr(), fd, name.as_ptr(), libc::RENAME_EXCL) };
        if status == 0 {
            break target;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != ErrorKind::AlreadyExists {
            return Err(err).with_context(|| format!("隔离无效采集批次 {id}"));
        }
        attempt = attempt.checked_add(1).context("隔离文件名冲突")?;
    };
    // Account for the successful rename even if directory sync fails and replay has to retry.
    let mut usage = dir.usage.lock().unwrap();
    usage.files -= 1;
    usage.bytes -= size;
    dir.file.sync_all()?;
    eprintln!("[log] 无效批次已隔离为 {target}: {reason:#}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_batches_are_preserved_and_do_not_block_valid_replay() -> Result<()> {
        let root = tempfile::tempdir()?;
        let queue_path = root.path().join("pending");
        let database = root.path().join("procnet.db");
        fs::create_dir(&queue_path)?;
        let malformed = b"not a collector batch";
        let malformed_id = format!("{:020}-bad.batch", 100_i64);
        fs::write(queue_path.join(&malformed_id), malformed)?;
        let preserved = queue_path.join(format!("{QUARANTINE}0-{malformed_id}.invalid"));
        fs::write(&preserved, b"previously quarantined batch")?;
        let newer_id = format!("{:020}-unknown.batch", 101_i64);
        let unsupported = serde_json::to_vec(&(2_u32, 101_i64, Vec::<Traffic>::new(), Vec::<PeerSample<String>>::new()))?;
        fs::write(queue_path.join(&newer_id), &unsupported)?;
        let symlink_id = format!("{:020}-link.batch", 102_i64);
        let target = root.path().join("outside");
        fs::write(&target, b"keep symlink target unchanged")?;
        std::os::unix::fs::symlink(&target, queue_path.join(&symlink_id))?;
        let db_path = database.clone();
        let mut queue = SampleQueue::start(queue_path.clone(), None, move || {
            let conn = Connection::open(db_path.clone())?;
            conn.busy_timeout(Duration::from_millis(100))?;
            db::create_tables(&conn)?;
            Ok(conn)
        })?;
        queue.enqueue(103, &[(42, "valid".into(), 12, 7)], &[])?;
        queue.finish()?;
        let conn = Connection::open(&database)?;
        assert_eq!(db::query_process(&conn, 103, 42)?[0].2, 12);
        assert_eq!(fs::read(&preserved)?, b"previously quarantined batch");
        assert_eq!(fs::read(queue_path.join(format!("{QUARANTINE}1-{malformed_id}.invalid")))?, malformed);
        assert_eq!(fs::read(queue_path.join(format!("{QUARANTINE}0-{newer_id}.invalid")))?, unsupported);
        assert_eq!(fs::read_link(queue_path.join(format!("{QUARANTINE}0-{symlink_id}.invalid")))?, target);
        assert_eq!(fs::read(&target)?, b"keep symlink target unchanged");
        let reopened = database.clone();
        SampleQueue::start(queue_path.clone(), None, move || Ok(Connection::open(&reopened)?))?.finish()?;
        assert!(pending_files(&queue_path)?.is_empty());
        assert_eq!(fs::read_dir(&queue_path)?.count(), 4);
        assert_eq!(db::query_process(&conn, 103, 42)?[0].2, 12);
        Ok(())
    }

    #[test]
    fn locked_database_spools_and_replays_after_restart() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("sample.pending");
        let database = root.path().join("db.sqlite");
        let locker = Connection::open(&database)?;
        locker.execute_batch("PRAGMA journal_mode = WAL; BEGIN IMMEDIATE")?;
        let start = || {
            let database = database.clone();
            SampleQueue::start(path.clone(), None, move || {
                let conn = Connection::open(&database)?;
                conn.busy_timeout(Duration::ZERO)?;
                db::create_tables(&conn)?;
                Ok(conn)
            })
        };
        let mut queue = start()?;
        assert!(start().is_err(), "only one worker may own a queue");
        let traffic = [(42, "test".into(), 10, 5)];
        let peer = PeerSample {
            protocol: "TCP", pid: 42, comm: "test".into(), peer: "1.1.1.1:443".into(),
            tx: 10, rx: 5, destination: Some(("example.com", "tls_sni")),
        };
        queue.enqueue(100, &traffic, std::slice::from_ref(&peer))?;
        queue.enqueue(99, &traffic, &[])?;
        assert_eq!(pending_files(&path)?.len(), 2);
        assert!(queue.finish().is_err());

        locker.execute_batch("COMMIT")?;
        let mut writer = Connection::open(&database)?;
        db::create_tables(&writer)?;
        let committed = pending_files(&path)?.into_iter().find(|(name, _)| name.starts_with("00000000000000000100-")).unwrap().0;
        db::write_sample(&mut writer, &committed, 100, &traffic, &[peer])?;
        fs::write(path.join(".staging-interrupted"), b"partial")?;
        start()?.finish()?;

        assert_eq!(fs::read_dir(&path)?.count(), 0);
        assert_eq!(db::query_process(&writer, 99, 42)?, [(42, "test".into(), 20, 10)]);
        let rows = db::query_peers(&writer, 99, 42, 5, "", "")?;
        assert_eq!((rows[0].tx, rows[0].rx, rows[0].host.as_deref()), (10, 5, Some("example.com")));
        Ok(())
    }

    #[test]
    fn replay_cleans_committed_batch_before_advancing_receipt() -> Result<()> {
        let root = tempfile::tempdir()?;
        for committed_ts in 100..104 {
            let mut conn = Connection::open_in_memory()?;
            db::create_tables(&conn)?;
            let path = root.path().join(committed_ts.to_string());
            fs::create_dir(&path)?;
            let traffic = vec![(42, "test".into(), 10, 5)];
            let mut bytes = 0;
            for ts in 100..104 {
                let id = format!("{ts:020}-fixture.batch");
                let peers: Vec<PeerSample<String>> = Vec::new();
                let payload = serde_json::to_vec(&(VERSION, ts, &traffic, &peers))?;
                fs::write(path.join(&id), &payload)?;
                bytes += payload.len() as u64;
                if ts == committed_ts {
                    db::write_sample(&mut conn, &id, ts, &traffic, &peers)?;
                }
            }
            let dir = Directory {
                owner: None,
                file: File::open(&path)?,
                path,
                usage: std::sync::Mutex::new(Usage { files: 4, bytes }),
            };
            drain(&dir, &mut conn)?;
            drain(&dir, &mut conn)?;
            assert!(pending_files(&dir.path)?.is_empty());
            assert_eq!(db::query_process(&conn, 100, 42)?, [(42, "test".into(), 40, 20)]);
        }
        Ok(())
    }

    #[test]
    fn queue_rejects_additions_at_either_limit() {
        assert!(Usage { files: MAX_FILES - 1, bytes: MAX_BYTES - 1 }.can_add(1));
        assert!(!Usage { files: MAX_FILES, bytes: 0 }.can_add(1));
        assert!(!Usage { files: 0, bytes: MAX_BYTES }.can_add(1));
        assert!(!Usage { files: 0, bytes: MAX_BYTES - 1 }.can_add(2));
    }
}
