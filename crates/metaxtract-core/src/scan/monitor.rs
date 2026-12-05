//! Bounded, durable polling. Discovery, full-content chunk verification and
//! comparison advance across polls; an incomplete cycle never proves deletion.
use super::{
    FileStamp, HashOptions, NativePath, ScanControl, ScanRoot, SymlinkPolicy, WalkEntry,
    WalkOptions, codec, walk::Walker,
};
use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::{
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::Arc,
};

const ROW_BUDGET: usize = 512 * 1024;
const PENDING_BYTE_BUDGET: u64 = 4 * 1024 * 1024;
const STEP_ROWS: usize = 512;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MonitorOptions {
    pub walk: WalkOptions,
    pub hash: HashOptions,
    pub max_poll_bytes: u64,
    pub queue_capacity: usize,
    pub poll_wall_time_ms: u64,
}
impl Default for MonitorOptions {
    fn default() -> Self {
        Self {
            walk: WalkOptions {
                max_directories: 10_000,
                ..Default::default()
            },
            hash: HashOptions {
                sha256: true,
                blake3: false,
                max_source_bytes: u64::MAX,
                ..Default::default()
            },
            max_poll_bytes: 64 * 1024 * 1024,
            queue_capacity: 256,
            poll_wall_time_ms: 10_000,
        }
    }
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct DirectoryChange {
    pub relative: NativePath,
    pub evidence_path: String,
    pub kind: String,
}
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct MonitorProgress {
    pub cycle: u64,
    pub phase: String,
    pub files_seen: u64,
    pub files_verified: u64,
    /// Source bytes read in this cycle, including retried chunks.
    pub bytes_hashed: u64,
    pub file_bytes_hashed: u64,
    pub file_size_bytes: u64,
    pub pending_changes: u64,
    pub completed_cycles: u64,
    pub unverified_files: u64,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ChangeBatch {
    pub changes: Vec<DirectoryChange>,
    pub full_rescan_required: bool,
    pub coverage_complete: bool,
    #[serde(default)]
    pub progress: MonitorProgress,
    #[serde(default)]
    pub coverage_reasons: Vec<String>,
}
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
struct Snapshot {
    relative: NativePath,
    stamp: FileStamp,
    #[serde(default)]
    change_token: Option<i128>,
    /// Domain-separated SHA-256 over ordered, fixed-size SHA-256 chunks and lengths.
    /// This is a monitor identity, never a standard file digest/cache key.
    signature: Option<String>,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct State {
    root: NativePath,
    root_device: u64,
    root_file_id: u64,
    options_digest: String,
    #[serde(default)]
    engine: String,
    progress: MonitorProgress,
    hash_cursor: i64,
    active_id: Option<i64>,
    #[serde(default)]
    chunk_chain: Vec<u8>,
    after: Option<String>,
    complete: bool,
    previous_complete: bool,
    has_baseline: bool,
    full_rescan_required: bool,
    reasons: Vec<String>,
    paused: bool,
}
pub struct DirectoryMonitor {
    root: Arc<ScanRoot>,
    source: PathBuf,
    options: MonitorOptions,
    connection: rusqlite::Connection,
    _temporary: Option<tempfile::NamedTempFile>,
    walker: Option<Walker>,
    untrusted_resumed_file: Option<i64>,
    state: State,
}

impl DirectoryMonitor {
    pub fn new(
        source: PathBuf,
        options: MonitorOptions,
        control: &ScanControl,
    ) -> io::Result<Self> {
        let temporary = tempfile::NamedTempFile::new()?;
        let path = temporary.path().to_path_buf();
        Self::open(source, options, &path, Some(temporary), control)
    }
    pub fn new_persistent(
        source: PathBuf,
        options: MonitorOptions,
        journal_path: impl AsRef<Path>,
        control: &ScanControl,
    ) -> io::Result<Self> {
        Self::open(source, options, journal_path.as_ref(), None, control)
    }
    fn open(
        source: PathBuf,
        mut options: MonitorOptions,
        path: &Path,
        temporary: Option<tempfile::NamedTempFile>,
        control: &ScanControl,
    ) -> io::Result<Self> {
        if options.walk.max_directories == 0
            || options.walk.max_directories > 10_000
            || options.walk.max_depth > 64
            || options.walk.max_entries == 0
            || options.walk.max_files == 0
            || options.walk.symlinks != SymlinkPolicy::Skip
            || !(1..=4096).contains(&options.queue_capacity)
            || !(1..=256 * 1024 * 1024).contains(&options.max_poll_bytes)
            || !(1..=60_000).contains(&options.poll_wall_time_ms)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid directory monitor bounds",
            ));
        }
        options.hash.validate()?;
        control.checkpoint()?;
        let root = ScanRoot::open(&source, SymlinkPolicy::Skip)?;
        if root.is_single_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "monitoring requires a directory",
            ));
        }
        if path
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            return Err(io::Error::other(
                "monitor journal cannot be a symbolic link",
            ));
        }
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()?.join(path)
        };
        for suffix in ["", "-journal", "-wal", "-shm"] {
            let mut name = absolute.as_os_str().to_owned();
            name.push(suffix);
            if let Some(relative) = root.relative_to_root(Path::new(&name))
                && !options.walk.excluded.contains(&relative)
            {
                options.walk.excluded.push(relative);
            }
        }
        let options_digest =
            super::walk::hex(&Sha256::digest(codec::encode(&options, ROW_BUDGET)?));
        let connection = super::incremental::open_paged_database(path, "monitor")?;
        connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA cache_size=-2048; PRAGMA temp_store=FILE; PRAGMA mmap_size=0;
            CREATE TABLE IF NOT EXISTS monitor_meta(version INTEGER NOT NULL);
            INSERT INTO monitor_meta SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM monitor_meta);
            CREATE TABLE IF NOT EXISTS monitor_state(id INTEGER PRIMARY KEY CHECK(id=1),data BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS monitor_previous(path TEXT PRIMARY KEY,data BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS monitor_current(id INTEGER PRIMARY KEY,path TEXT UNIQUE NOT NULL,data BLOB NOT NULL,verified INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS monitor_chunks(file INTEGER NOT NULL,chunk INTEGER NOT NULL,length INTEGER NOT NULL,digest BLOB NOT NULL,PRIMARY KEY(file,chunk));
            CREATE TABLE IF NOT EXISTS monitor_removed(path TEXT PRIMARY KEY,data BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS monitor_pending(path TEXT PRIMARY KEY,data BLOB NOT NULL);").map_err(io::Error::other)?;
        let version: i64 = connection
            .query_row("SELECT version FROM monitor_meta", [], |r| r.get(0))
            .map_err(io::Error::other)?;
        if version != 1 {
            return Err(io::Error::other("unsupported monitor journal version"));
        }
        let existing: Option<Vec<u8>> = connection
            .query_row("SELECT data FROM monitor_state WHERE id=1", [], |r| {
                r.get(0)
            })
            .optional()
            .map_err(io::Error::other)?;
        let restarting = existing.is_some();
        let mut state: State = if let Some(data) = existing {
            codec::decode(&data, ROW_BUDGET)?
        } else {
            State {
                root: root.original.clone(),
                root_device: root.stamp.device,
                root_file_id: root.stamp.file_id,
                options_digest: options_digest.clone(),
                engine: super::engine_fingerprint().into(),
                progress: MonitorProgress {
                    phase: "idle".into(),
                    ..Default::default()
                },
                hash_cursor: 0,
                active_id: None,
                chunk_chain: Vec::new(),
                after: None,
                complete: false,
                previous_complete: false,
                has_baseline: false,
                full_rescan_required: false,
                reasons: Vec::new(),
                paused: false,
            }
        };
        if state.root != root.original
            || state.root_device != root.stamp.device
            || state.root_file_id != root.stamp.file_id
            || state.options_digest != options_digest
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "monitor journal root, identity or options mismatch",
            ));
        }
        if state.engine != super::engine_fingerprint() {
            // An engine upgrade starts a fresh reference, rather than resuming
            // cryptographic checkpoints created by different code.
            state.engine = super::engine_fingerprint().into();
            state.progress.phase = "idle".into();
            state.active_id = None;
            state.chunk_chain.clear();
            state.complete = false;
            state.previous_complete = false;
            state.has_baseline = false;
            state.full_rescan_required = true;
            add_reason(&mut state, "engine_changed_gap");
            connection.execute_batch("DELETE FROM monitor_current;DELETE FROM monitor_chunks;DELETE FROM monitor_removed;DELETE FROM monitor_previous;DELETE FROM monitor_pending;").map_err(io::Error::other)?;
        }
        if restarting {
            state.complete = false;
            state.full_rescan_required = true;
            add_reason(&mut state, "restart_gap");
            connection
                .execute("DELETE FROM monitor_pending", [])
                .map_err(io::Error::other)?;
            if state.progress.phase == "discovery" {
                // OS directory iterators are not portable durable cursors. Restart
                // enumeration rather than assuming the unseen suffix is absent.
                connection.execute_batch("DELETE FROM monitor_current; DELETE FROM monitor_chunks; DELETE FROM monitor_removed;").map_err(io::Error::other)?;
                state.progress.phase = "idle".into();
                state.complete = false;
            } else if state.active_id.is_some() {
                // Rechecking the full prefix closes the process-offline gap, even
                // on platforms without a trustworthy change timestamp.
                connection
                    .execute("DELETE FROM monitor_chunks", [])
                    .map_err(io::Error::other)?;
                state.progress.file_bytes_hashed = 0;
                state.chunk_chain.clear();
                add_reason(&mut state, "restart_active_file_reverify");
            }
        }
        let mut monitor = Self {
            source: root.original.to_path()?,
            root,
            options,
            connection,
            _temporary: temporary,
            walker: None,
            untrusted_resumed_file: None,
            state,
        };
        monitor.save()?;
        if !restarting {
            monitor.poll(control)?;
        }
        Ok(monitor)
    }

    fn save(&self) -> io::Result<()> {
        self.connection.execute("INSERT INTO monitor_state(id,data) VALUES(1,?1) ON CONFLICT(id) DO UPDATE SET data=excluded.data",[codec::encode(&self.state,ROW_BUDGET)?]).map_err(io::Error::other)?;
        Ok(())
    }
    fn incomplete(&mut self, reason: &str) {
        self.state.complete = false;
        self.state.full_rescan_required = true;
        add_reason(&mut self.state, reason);
    }
    fn begin_cycle(&mut self) -> io::Result<()> {
        self.connection.execute_batch("DELETE FROM monitor_current; DELETE FROM monitor_chunks; DELETE FROM monitor_removed;").map_err(io::Error::other)?;
        let next = self.state.progress.cycle.saturating_add(1);
        let completed = self.state.progress.completed_cycles;
        self.state.progress = MonitorProgress {
            cycle: next,
            phase: "discovery".into(),
            completed_cycles: completed,
            ..Default::default()
        };
        self.state.hash_cursor = 0;
        self.state.active_id = None;
        self.state.chunk_chain.clear();
        self.state.after = None;
        self.state.complete = true;
        // Gap reasons remain visible until the next cycle completes; ordinary
        // per-cycle limits/errors are replaced on a fresh cycle.
        self.state
            .reasons
            .retain(|r| r.ends_with("_gap") || r == "restart_active_file_reverify");
        self.walker = Some(self.root.walk(self.options.walk.clone())?);
        self.save()
    }
    fn snapshot(&self, table: &str, path: &str) -> io::Result<Option<Snapshot>> {
        let sql = match table {
            "previous" => "SELECT data FROM monitor_previous WHERE path=?1",
            _ => "SELECT data FROM monitor_current WHERE path=?1",
        };
        let data: Option<Vec<u8>> = self
            .connection
            .query_row(sql, [path], |r| r.get(0))
            .optional()
            .map_err(io::Error::other)?;
        data.map(|d| codec::decode(&d, ROW_BUDGET)).transpose()
    }
    fn enqueue(&mut self, path: &str, snapshot: &Snapshot, kind: &str) -> io::Result<()> {
        let exists: bool = self
            .connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM monitor_pending WHERE path=?1)",
                [path],
                |r| r.get(0),
            )
            .map_err(io::Error::other)?;
        let (count, bytes): (u64, u64) = self
            .connection
            .query_row(
                "SELECT count(*),coalesce(sum(length(data)),0) FROM monitor_pending",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(io::Error::other)?;
        let change = DirectoryChange {
            relative: snapshot.relative.clone(),
            evidence_path: path.into(),
            kind: kind.into(),
        };
        let encoded = codec::encode(&change, ROW_BUDGET)?;
        if (!exists && count >= self.options.queue_capacity as u64)
            || bytes.saturating_add(encoded.len() as u64) > PENDING_BYTE_BUDGET
        {
            self.connection
                .execute("DELETE FROM monitor_pending", [])
                .map_err(io::Error::other)?;
            self.state.full_rescan_required = true;
            add_reason(&mut self.state, "change_queue_overflow");
            return Ok(());
        }
        self.connection.execute("INSERT INTO monitor_pending(path,data) VALUES(?1,?2) ON CONFLICT(path) DO UPDATE SET data=excluded.data",params![path,encoded]).map_err(io::Error::other)?;
        Ok(())
    }
    fn discover_step(&mut self) -> io::Result<bool> {
        match self.walker.as_mut().and_then(Iterator::next) {
            Some(WalkEntry::File(file)) => {
                self.state.progress.files_seen += 1;
                let snapshot = Snapshot {
                    change_token: change_token(&file.file, &file.stamp),
                    relative: file.relative,
                    stamp: file.stamp,
                    signature: None,
                };
                let added = self
                    .connection
                    .execute(
                        "INSERT OR IGNORE INTO monitor_current(path,data) VALUES(?1,?2)",
                        params![
                            file.evidence_path.as_str(),
                            codec::encode(&snapshot, ROW_BUDGET)?
                        ],
                    )
                    .map_err(io::Error::other)?;
                if added == 0 {
                    self.incomplete("duplicate_discovery_path");
                }
                Ok(true)
            }
            Some(WalkEntry::Notice { code, .. }) => {
                self.state.progress.unverified_files += 1;
                self.incomplete(&code);
                Ok(true)
            }
            None => {
                self.walker = None;
                self.state.progress.phase = "hashing".into();
                self.state.after = None;
                Ok(false)
            }
        }
    }
    fn fail_file(&mut self, id: i64, reason: &str) -> io::Result<()> {
        self.incomplete(reason);
        self.state.progress.unverified_files += 1;
        self.state.hash_cursor = id;
        self.state.active_id = None;
        self.state.chunk_chain.clear();
        self.state.progress.file_bytes_hashed = 0;
        self.state.progress.file_size_bytes = 0;
        self.connection
            .execute("DELETE FROM monitor_chunks WHERE file=?1", [id])
            .map_err(io::Error::other)?;
        self.save()
    }
    fn hash_step(&mut self, remaining: &mut u64, control: &ScanControl) -> io::Result<bool> {
        let row: Option<(i64, String, Vec<u8>)> = if let Some(id) = self.state.active_id {
            self.connection
                .query_row(
                    "SELECT id,path,data FROM monitor_current WHERE id=?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(io::Error::other)?
        } else {
            self.connection
                .query_row(
                    "SELECT id,path,data FROM monitor_current WHERE id>?1 ORDER BY id LIMIT 1",
                    [self.state.hash_cursor],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(io::Error::other)?
        };
        let Some((id, _path, data)) = row else {
            self.state.progress.phase = "compare_current".into();
            self.state.after = None;
            return Ok(false);
        };
        let mut snapshot: Snapshot = codec::decode(&data, ROW_BUDGET)?;
        if self.state.active_id.is_none() {
            self.state.active_id = Some(id);
            self.state.chunk_chain.clear();
            self.state.progress.file_bytes_hashed = 0;
            self.state.progress.file_size_bytes = snapshot.stamp.size_bytes;
        }
        if snapshot.stamp.size_bytes > self.options.hash.max_source_bytes {
            self.fail_file(id, "hash_source_limit")?;
            return Ok(true);
        }
        let mut file = match self.root.open_file(&snapshot.relative, SymlinkPolicy::Skip) {
            Ok(v) => v,
            Err(e) => {
                self.fail_file(id, &format!("hash_open_{:?}", e.kind()))?;
                return Ok(true);
            }
        };
        if file.stamp != snapshot.stamp
            || change_token(&file.file, &file.stamp) != snapshot.change_token
        {
            self.fail_file(id, "changed_since_discovery")?;
            return Ok(true);
        }
        let chunk_size = (self.options.hash.buffer_bytes as u64)
            .min(1024 * 1024)
            .min(self.options.max_poll_bytes);
        if *remaining
            < chunk_size.min(
                snapshot
                    .stamp
                    .size_bytes
                    .saturating_sub(self.state.progress.file_bytes_hashed),
            )
        {
            return Ok(false);
        }
        let offset = self.state.progress.file_bytes_hashed;
        if offset == 0
            && snapshot.change_token.is_none()
            && snapshot.stamp.size_bytes <= self.options.max_poll_bytes
            && snapshot.stamp.size_bytes > *remaining
        {
            return Ok(false);
        }
        if self.untrusted_resumed_file == Some(id) && snapshot.change_token.is_none() {
            self.fail_file(id, "change_timestamp_unavailable_for_multipoll_hash")?;
            return Ok(true);
        }
        let length = chunk_size.min(snapshot.stamp.size_bytes.saturating_sub(offset));
        control.checkpoint()?;
        file.file.seek(SeekFrom::Start(offset))?;
        if length > 0 {
            let mut buffer = vec![0u8; length as usize];
            if let Err(e) = file.file.read_exact(&mut buffer) {
                self.fail_file(id, &format!("hash_read_{:?}", e.kind()))?;
                return Ok(true);
            }
            self.state.progress.bytes_hashed =
                self.state.progress.bytes_hashed.saturating_add(length);
            *remaining = remaining.saturating_sub(length);
            if !snapshot_matches(&file.file, &snapshot)? {
                self.fail_file(id, "changed_during_hash")?;
                return Ok(true);
            }
            let mut chain = Sha256::new();
            chain.update(b"MetaXtract monitor chunk chain v1\0");
            chain.update(&self.state.chunk_chain);
            chain.update((offset / chunk_size).to_le_bytes());
            chain.update(length.to_le_bytes());
            chain.update(Sha256::digest(&buffer));
            self.state.chunk_chain = chain.finalize().to_vec();
            self.state.progress.file_bytes_hashed += length;
        }
        if self.state.progress.file_bytes_hashed == snapshot.stamp.size_bytes {
            let reopened = self.root.open_file(&snapshot.relative, SymlinkPolicy::Skip);
            if !reopened.is_ok_and(|f| {
                f.stamp == snapshot.stamp
                    && change_token(&f.file, &f.stamp) == snapshot.change_token
            }) || !snapshot_matches(&file.file, &snapshot)?
            {
                self.fail_file(id, "changed_during_hash")?;
                return Ok(true);
            }
            let mut digest = Sha256::new();
            digest.update(b"MetaXtract monitor complete chunk chain v1\0");
            digest.update(chunk_size.to_le_bytes());
            digest.update(snapshot.stamp.size_bytes.to_le_bytes());
            digest.update(&self.state.chunk_chain);
            snapshot.signature = Some(super::walk::hex(&digest.finalize()));
            self.connection
                .execute(
                    "UPDATE monitor_current SET data=?2,verified=1 WHERE id=?1",
                    params![id, codec::encode(&snapshot, ROW_BUDGET)?],
                )
                .map_err(io::Error::other)?;
            self.connection
                .execute("DELETE FROM monitor_chunks WHERE file=?1", [id])
                .map_err(io::Error::other)?;
            self.state.progress.files_verified += 1;
            self.state.hash_cursor = id;
            self.state.active_id = None;
            self.state.chunk_chain.clear();
            self.state.progress.file_bytes_hashed = 0;
            self.state.progress.file_size_bytes = 0;
        }
        self.save()?;
        Ok(true)
    }
    fn compare_step(&mut self) -> io::Result<bool> {
        let row:Option<(String,Vec<u8>,bool)>=self.connection.query_row("SELECT path,data,verified FROM monitor_current WHERE path>?1 ORDER BY path LIMIT 1",[self.state.after.as_deref().unwrap_or("")],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(io::Error::other)?;
        let Some((path, data, verified)) = row else {
            self.state.progress.phase = "validate_missing".into();
            self.state.after = None;
            return Ok(false);
        };
        let snapshot: Snapshot = codec::decode(&data, ROW_BUDGET)?;
        if verified && self.state.has_baseline {
            let kind = match self.snapshot("previous", &path)? {
                None if self.state.previous_complete => Some("added"),
                None => None,
                Some(old)
                    if old.stamp.device != snapshot.stamp.device
                        || old.stamp.file_id != snapshot.stamp.file_id =>
                {
                    Some("replaced")
                }
                Some(old) if old != snapshot => Some("changed"),
                Some(_) => None,
            };
            if let Some(kind) = kind {
                self.enqueue(&path, &snapshot, kind)?;
            }
        }
        self.state.after = Some(path);
        Ok(true)
    }
    fn missing_step(&mut self) -> io::Result<bool> {
        let row:Option<(String,Vec<u8>)>=self.connection.query_row("SELECT path,data FROM monitor_previous WHERE path>?1 AND NOT EXISTS(SELECT 1 FROM monitor_current WHERE monitor_current.path=monitor_previous.path) ORDER BY path LIMIT 1",[self.state.after.as_deref().unwrap_or("")],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(io::Error::other)?;
        let Some((path, data)) = row else {
            self.state.progress.phase = "publish_removed".into();
            self.state.after = None;
            return Ok(false);
        };
        let snapshot: Snapshot = codec::decode(&data, ROW_BUDGET)?;
        if self.state.complete {
            match self.root.open_file(&snapshot.relative, SymlinkPolicy::Skip) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    self.connection
                        .execute(
                            "INSERT OR REPLACE INTO monitor_removed(path,data) VALUES(?1,?2)",
                            params![path, data],
                        )
                        .map_err(io::Error::other)?;
                }
                Err(e) => {
                    self.incomplete(&format!("missing_path_{:?}", e.kind()));
                    self.state.progress.unverified_files += 1;
                }
                Ok(_) => {
                    self.incomplete("namespace_changed_during_cycle");
                    self.state.progress.unverified_files += 1;
                }
            }
        } else {
            self.state.progress.unverified_files += 1;
        }
        self.state.after = Some(path);
        Ok(true)
    }
    fn publish_step(&mut self) -> io::Result<bool> {
        if self.state.complete && self.state.previous_complete {
            let row: Option<(String, Vec<u8>)> = self
                .connection
                .query_row(
                    "SELECT path,data FROM monitor_removed WHERE path>?1 ORDER BY path LIMIT 1",
                    [self.state.after.as_deref().unwrap_or("")],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(io::Error::other)?;
            if let Some((path, data)) = row {
                let snapshot = codec::decode(&data, ROW_BUDGET)?;
                self.enqueue(&path, &snapshot, "removed")?;
                self.state.after = Some(path);
                return Ok(true);
            }
        }
        // The database executes this merge with disk-backed pages; no collection
        // of the full namespace is loaded into application memory.
        if self.state.complete {
            self.connection
                .execute("DELETE FROM monitor_previous", [])
                .map_err(io::Error::other)?;
        }
        self.connection.execute("INSERT INTO monitor_previous(path,data) SELECT path,data FROM monitor_current WHERE verified=1 ON CONFLICT(path) DO UPDATE SET data=excluded.data",[]).map_err(io::Error::other)?;
        self.state.has_baseline = true;
        if self.state.complete && !self.state.previous_complete {
            // The application's first scan may have run while this paged
            // reference was still being built. Reconcile that initial gap.
            self.state.full_rescan_required = true;
            add_reason(&mut self.state, "initial_baseline_completed");
        }
        if self.state.complete {
            self.state.previous_complete = true;
            self.state.progress.completed_cycles += 1;
        }
        self.state.progress.phase = "idle".into();
        self.state.after = None;
        self.save()?;
        Ok(false)
    }

    pub fn poll(&mut self, control: &ScanControl) -> io::Result<()> {
        // One durable transaction per bounded poll, rather than fsync per row.
        // A process crash replays at most one poll from its committed cursor.
        self.connection
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(io::Error::other)?;
        let result = self.poll_inner(control);
        if result.is_err() {
            self.incomplete("interruption_or_poll_error_gap");
        }
        if let Err(error) = self.save().and_then(|_| {
            self.connection
                .execute_batch("COMMIT")
                .map_err(io::Error::other)
        }) {
            let _ = self.connection.execute_batch("ROLLBACK");
            if let Ok(data) =
                self.connection
                    .query_row("SELECT data FROM monitor_state WHERE id=1", [], |r| {
                        r.get::<_, Vec<u8>>(0)
                    })
                && let Ok(saved) = codec::decode::<State>(&data, ROW_BUDGET)
            {
                self.state = saved;
            }
            self.incomplete("checkpoint_commit_failed");
            self.state.progress.phase = "idle".into();
            self.state.active_id = None;
            self.walker = None;
            return Err(error);
        }
        result
    }
    fn poll_inner(&mut self, control: &ScanControl) -> io::Result<()> {
        control.checkpoint()?;
        if self.state.paused {
            return Ok(());
        }
        let root = ScanRoot::open(&self.source, SymlinkPolicy::Skip)?;
        if root.stamp.device != self.root.stamp.device
            || root.stamp.file_id != self.root.stamp.file_id
        {
            self.incomplete("root_identity_changed");
            self.save()?;
            return Err(io::Error::other(
                "monitored root identity changed; select the directory again",
            ));
        }
        if self.state.progress.phase == "idle" {
            self.begin_cycle()?;
        }
        self.untrusted_resumed_file = if self.state.progress.file_bytes_hashed > 0 {
            self.state.active_id
        } else {
            None
        };
        let context = control.context(self.options.poll_wall_time_ms);
        let mut remaining = self.options.max_poll_bytes;
        let mut steps = 0;
        loop {
            if context.checkpoint().is_err() {
                if control.checkpoint().is_err() {
                    self.incomplete("interruption_gap");
                    self.save()?;
                    return control.checkpoint();
                }
                break;
            }
            let advanced = match self.state.progress.phase.as_str() {
                "discovery" => self.discover_step()?,
                "hashing" => {
                    if remaining == 0 && self.state.progress.file_size_bytes > 0 {
                        break;
                    }
                    self.hash_step(&mut remaining, control)?
                }
                "compare_current" => self.compare_step()?,
                "validate_missing" => self.missing_step()?,
                "publish_removed" => self.publish_step()?,
                "idle" => break,
                _ => return Err(io::Error::other("invalid monitor checkpoint phase")),
            };
            steps += usize::from(advanced);
            if steps >= STEP_ROWS {
                break;
            }
            if !advanced && self.state.progress.phase == "hashing" && remaining == 0 {
                break;
            }
            // A partial final poll budget smaller than the next fixed chunk is
            // carried by the durable cursor into the next pass.
            if !advanced && self.state.progress.phase == "hashing" && self.state.active_id.is_some()
            {
                break;
            }
        }
        self.save()
    }
    pub fn pause(&mut self) {
        self.state.complete = false;
        self.state.paused = true;
        self.state.full_rescan_required = true;
        add_reason(&mut self.state, "pause_gap");
        let _ = self.connection.execute("DELETE FROM monitor_pending", []);
        let _ = self.save();
    }
    pub fn resume(&mut self) {
        self.state.complete = false;
        self.state.paused = false;
        self.state.full_rescan_required = true;
        add_reason(&mut self.state, "resume_gap");
        if self.state.active_id.is_some() {
            let _ = self.connection.execute("DELETE FROM monitor_chunks", []);
            self.state.progress.file_bytes_hashed = 0;
            self.state.chunk_chain.clear();
        }
        let _ = self.save();
    }
    pub fn request_rescan(&mut self) {
        self.state.full_rescan_required = true;
        add_reason(&mut self.state, "explicit_rescan_requested");
        let _ = self.save();
    }
    pub fn progress(&self) -> MonitorProgress {
        let mut progress = self.state.progress.clone();
        progress.pending_changes = self
            .connection
            .query_row("SELECT count(*) FROM monitor_pending", [], |r| r.get(0))
            .unwrap_or(0);
        if self.state.paused {
            progress.phase = "paused".into();
        }
        progress
    }
    pub fn drain(&mut self) -> ChangeBatch {
        let result = (|| -> io::Result<Vec<DirectoryChange>> {
            let mut query = self
                .connection
                .prepare("SELECT data FROM monitor_pending ORDER BY path LIMIT ?1")
                .map_err(io::Error::other)?;
            let mut rows = query
                .query([self.options.queue_capacity])
                .map_err(io::Error::other)?;
            let mut changes = Vec::new();
            while let Some(row) = rows.next().map_err(io::Error::other)? {
                let bytes: Vec<u8> = row.get(0).map_err(io::Error::other)?;
                changes.push(codec::decode(&bytes, ROW_BUDGET)?);
            }
            drop(rows);
            drop(query);
            self.connection
                .execute("DELETE FROM monitor_pending", [])
                .map_err(io::Error::other)?;
            Ok(changes)
        })();
        let mut changes = match result {
            Ok(v) => v,
            Err(_) => {
                self.incomplete("pending_journal_error");
                Vec::new()
            }
        };
        // No removal can leave the monitor before the complete cycle is
        // durably committed. An early drain requests a rescan instead.
        if !self.state.complete || self.state.progress.phase != "idle" || self.state.paused {
            let count = changes.len();
            changes.retain(|c| c.kind != "removed");
            if changes.len() != count {
                self.state.full_rescan_required = true;
                add_reason(&mut self.state, "removal_delivery_deferred_to_rescan");
            }
        }
        let progress = self.progress();
        let mut reasons = self.state.reasons.clone();
        let mut coverage =
            self.state.complete && self.state.progress.phase == "idle" && !self.state.paused;
        if !coverage && !self.state.paused && self.state.progress.phase != "idle" {
            reasons.push("cycle_in_progress".into());
        }
        let mut full_rescan_required = self.state.full_rescan_required;
        self.state.full_rescan_required = false;
        if self.save().is_err() {
            self.state.full_rescan_required = true;
            full_rescan_required = true;
            coverage = false;
            reasons.push("checkpoint_write_failed".into());
        }
        ChangeBatch {
            changes,
            full_rescan_required,
            coverage_complete: coverage,
            progress,
            coverage_reasons: reasons,
        }
    }
}
fn change_token(file: &std::fs::File, stamp: &FileStamp) -> Option<i128> {
    if stamp.changed_ns.is_some() {
        return stamp.changed_ns;
    }
    #[cfg(windows)]
    {
        metaxtract_native::file_change_time_ns(file)
    }
    #[cfg(not(windows))]
    {
        let _ = file;
        None
    }
}
fn snapshot_matches(file: &std::fs::File, snapshot: &Snapshot) -> io::Result<bool> {
    let stamp = FileStamp::read(file)?;
    Ok(stamp == snapshot.stamp && change_token(file, &stamp) == snapshot.change_token)
}

fn add_reason(state: &mut State, reason: &str) {
    if state.reasons.len() < 32 && !state.reasons.iter().any(|r| r == reason) {
        state.reasons.push(reason.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn finish(m: &mut DirectoryMonitor, c: &ScanControl) -> ChangeBatch {
        for _ in 0..100_000 {
            if m.state.progress.phase == "idle" {
                return m.drain();
            }
            m.poll(c).unwrap();
        }
        panic!("monitor did not finish")
    }
    #[test]
    fn real_changes_deduplicate_pause_resume_and_overflow() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("a");
        std::fs::write(&source, b"AAAA").unwrap();
        let control = ScanControl::new();
        let options = MonitorOptions {
            queue_capacity: 1,
            ..Default::default()
        };
        let mut monitor = DirectoryMonitor::new(temp.path().into(), options, &control).unwrap();
        assert!(finish(&mut monitor, &control).changes.is_empty());
        let modified = std::fs::metadata(&source).unwrap().modified().unwrap();
        std::fs::write(&source, b"BBBB").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&source)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(modified))
            .unwrap();
        monitor.poll(&control).unwrap();
        assert_eq!(finish(&mut monitor, &control).changes.len(), 1);
        monitor.pause();
        std::fs::write(&source, b"CCCC").unwrap();
        monitor.poll(&control).unwrap();
        assert!(monitor.drain().changes.is_empty());
        monitor.resume();
        monitor.poll(&control).unwrap();
        assert!(finish(&mut monitor, &control).full_rescan_required);
        std::fs::rename(&source, temp.path().join("b")).unwrap();
        monitor.poll(&control).unwrap();
        assert!(finish(&mut monitor, &control).full_rescan_required);
        std::fs::remove_file(temp.path().join("b")).unwrap();
        monitor.poll(&control).unwrap();
        assert_eq!(finish(&mut monitor, &control).changes[0].kind, "removed");
        control.cancel();
        assert!(monitor.poll(&control).is_err());
    }
    #[test]
    fn large_file_progresses_across_polls_and_restart_reverifies_prefix() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("source");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("large"), vec![7; 100_000]).unwrap();
        let path = temp.path().join("monitor.sqlite");
        let control = ScanControl::new();
        let options = MonitorOptions {
            max_poll_bytes: 8192,
            ..Default::default()
        };
        let mut monitor =
            DirectoryMonitor::new_persistent(dir.clone(), options.clone(), &path, &control)
                .unwrap();
        assert!(!monitor.drain().coverage_complete);
        let before = monitor.progress();
        assert!(before.file_bytes_hashed > 0);
        assert!(before.file_bytes_hashed < 100_000);
        drop(monitor);
        let mut monitor = DirectoryMonitor::new_persistent(dir, options, &path, &control).unwrap();
        assert_eq!(monitor.progress().file_bytes_hashed, 0);
        let batch = finish(&mut monitor, &control);
        let opened = monitor
            .root
            .open_file(
                &NativePath::from_path(Path::new("large")),
                SymlinkPolicy::Skip,
            )
            .unwrap();
        if change_token(&opened.file, &opened.stamp).is_some() {
            assert!(!batch.coverage_complete); // the restarted cycle contains an offline gap
            assert_eq!(batch.progress.files_verified, 1);
            monitor.poll(&control).unwrap();
            assert!(finish(&mut monitor, &control).coverage_complete);
        } else {
            assert!(!batch.coverage_complete);
            assert!(
                batch
                    .coverage_reasons
                    .iter()
                    .any(|r| r == "change_timestamp_unavailable_for_multipoll_hash")
            );
        }
        assert!(batch.coverage_reasons.contains(&"restart_gap".into()));
        assert!(batch.full_rescan_required);
    }
    #[test]
    fn incomplete_discovery_and_mutation_never_claim_removal() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("a");
        std::fs::write(&source, vec![1; 100_000]).unwrap();
        let control = ScanControl::new();
        let options = MonitorOptions {
            max_poll_bytes: 8192,
            ..Default::default()
        };
        let mut monitor = DirectoryMonitor::new(temp.path().into(), options, &control).unwrap();
        finish(&mut monitor, &control);
        monitor.poll(&control).unwrap();
        std::fs::write(&source, vec![2; 100_000]).unwrap();
        let batch = finish(&mut monitor, &control);
        assert!(!batch.coverage_complete);
        assert!(batch.changes.iter().all(|c| c.kind != "removed"));
        assert!(batch.progress.unverified_files > 0);
        monitor.poll(&control).unwrap();
        let batch = finish(&mut monitor, &control);
        let opened = monitor
            .root
            .open_file(&NativePath::from_path(Path::new("a")), SymlinkPolicy::Skip)
            .unwrap();
        if change_token(&opened.file, &opened.stamp).is_some() {
            assert!(batch.coverage_complete);
            assert_eq!(batch.changes[0].kind, "changed");
        } else {
            assert!(!batch.coverage_complete);
            assert!(
                batch
                    .coverage_reasons
                    .iter()
                    .any(|r| r == "change_timestamp_unavailable_for_multipoll_hash")
            );
        }
    }
    #[test]
    fn persistent_journal_rejects_other_root_and_options() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        std::fs::create_dir(&source).unwrap();
        let other = temp.path().join("other");
        std::fs::create_dir(&other).unwrap();
        let journal = temp.path().join("monitor.sqlite");
        let control = ScanControl::new();
        let monitor = DirectoryMonitor::new_persistent(
            source.clone(),
            MonitorOptions::default(),
            &journal,
            &control,
        )
        .unwrap();
        drop(monitor);
        assert!(
            DirectoryMonitor::new_persistent(other, MonitorOptions::default(), &journal, &control)
                .is_err()
        );
        let changed = MonitorOptions {
            max_poll_bytes: 8192,
            ..Default::default()
        };
        assert!(
            DirectoryMonitor::new_persistent(source.clone(), changed, &journal, &control).is_err()
        );
        std::fs::rename(&source, temp.path().join("old-source")).unwrap();
        std::fs::create_dir(&source).unwrap();
        assert!(
            DirectoryMonitor::new_persistent(source, MonitorOptions::default(), &journal, &control)
                .is_err()
        );
    }
    #[test]
    fn engine_upgrade_discards_old_checkpoint_and_requests_reference_rebuild() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("a"), b"content").unwrap();
        let journal = temp.path().join("monitor.sqlite");
        let control = ScanControl::new();
        let monitor = DirectoryMonitor::new_persistent(
            source.clone(),
            MonitorOptions::default(),
            &journal,
            &control,
        )
        .unwrap();
        let mut state = monitor.state.clone();
        drop(monitor);
        state.engine = "different-engine".into();
        let conn = super::super::incremental::open_paged_database(&journal, "monitor").unwrap();
        conn.execute(
            "UPDATE monitor_state SET data=?1",
            [codec::encode(&state, ROW_BUDGET).unwrap()],
        )
        .unwrap();
        drop(conn);
        let mut monitor =
            DirectoryMonitor::new_persistent(source, MonitorOptions::default(), &journal, &control)
                .unwrap();
        let batch = monitor.drain();
        assert!(!batch.coverage_complete);
        assert!(batch.full_rescan_required);
        assert!(
            batch
                .coverage_reasons
                .iter()
                .any(|r| r == "engine_changed_gap")
        );
        monitor.poll(&control).unwrap();
        let batch = finish(&mut monitor, &control);
        assert!(batch.coverage_complete);
        assert!(batch.changes.is_empty());
        assert!(batch.full_rescan_required);
    }
}
