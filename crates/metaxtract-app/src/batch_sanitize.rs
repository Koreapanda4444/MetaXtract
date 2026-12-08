//! Durable orchestration around `sanitize::create_copy`; never replaces evidence or outputs.
use crate::{core::scan::*, sanitize, schema::*, storage};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub const MAX_FILES: usize = 10_000;
const MAX_MANIFEST_BYTES: usize = 64 * 1024 * 1024;
const MAX_JOURNAL_BYTES: usize = 128 * 1024 * 1024;
const MAX_RECEIPT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, Eq, PartialEq)]
pub enum CollisionPolicy {
    /// Allocate a numbered name during planning. A later race is a per-file failure.
    #[default]
    Number,
    Skip,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchSource {
    pub input: NativePath,
    pub display: String,
    pub expected_sha256: Option<String>,
    pub skip_reason: Option<String>,
}
impl BatchSource {
    pub fn file(path: impl AsRef<Path>) -> Self {
        let path = path.as_ref();
        Self {
            input: NativePath::from_path(path),
            display: path.to_string_lossy().into_owned(),
            expected_sha256: None,
            skip_reason: None,
        }
    }
}
#[derive(Clone, Debug)]
pub struct BatchRequest {
    pub job_directory: PathBuf,
    pub output_directory: PathBuf,
    pub sources: Vec<BatchSource>,
    pub suffix: String,
    pub collision: CollisionPolicy,
    pub allow_signature_invalidation: bool,
    pub options: ScanOptions,
}
impl BatchRequest {
    pub fn new(job_directory: PathBuf, output_directory: PathBuf) -> Self {
        Self {
            job_directory,
            output_directory,
            sources: Vec::new(),
            suffix: "-sanitized".into(),
            collision: CollisionPolicy::Number,
            allow_signature_invalidation: false,
            options: ScanOptions::default(),
        }
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub enum ItemState {
    Pending,
    Running,
    Succeeded,
    /// A receipt exists, but original/output hashes have not been rechecked in this session.
    Unverified,
    Failed,
    Skipped,
    Cancelled,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchItem {
    pub id: usize,
    pub source: BatchSource,
    pub output: Option<NativePath>,
    pub output_display: Option<String>,
    pub planned_identity: Option<FileStamp>,
    pub state: ItemState,
    pub attempts: u32,
    pub message: Option<String>,
    pub receipt_sha256: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchManifest {
    pub schema: u32,
    pub job_id: String,
    pub output_directory: NativePath,
    pub output_device: u64,
    pub output_file_id: u64,
    pub suffix: String,
    pub collision: CollisionPolicy,
    pub allow_signature_invalidation: bool,
    pub options: ScanOptions,
    pub items: Vec<BatchItem>,
    pub sequence: u64,
    pub stopped: Option<StopReason>,
    pub scope: String,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BatchSummary {
    pub total: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub skipped: usize,
    pub pending: usize,
    pub cancelled: usize,
    pub unverified: usize,
    pub stopped: Option<StopReason>,
}
impl BatchManifest {
    pub fn summary(&self) -> BatchSummary {
        let mut out = BatchSummary {
            total: self.items.len(),
            stopped: self.stopped,
            ..Default::default()
        };
        for item in &self.items {
            match item.state {
                ItemState::Succeeded => out.succeeded += 1,
                ItemState::Failed => out.failed += 1,
                ItemState::Skipped => out.skipped += 1,
                ItemState::Cancelled => out.cancelled += 1,
                ItemState::Unverified => out.unverified += 1,
                ItemState::Pending | ItemState::Running => out.pending += 1,
            }
        }
        out
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchEvent {
    pub sequence: u64,
    pub kind: String,
    pub item: Option<BatchItem>,
    pub summary: BatchSummary,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct JournalEntry {
    event: BatchEvent,
    stopped: Option<StopReason>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchReceipt {
    pub schema: u32,
    pub job_id: String,
    pub item_id: usize,
    pub input: NativePath,
    pub allow_signature_invalidation: bool,
    pub copy: sanitize::SanitizedCopy,
}
/// Holds an OS advisory lock released automatically if the process exits.
pub struct BatchJob {
    directory: PathBuf,
    manifest: BatchManifest,
    _lock: File,
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn digest(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}
fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|c| c.is_ascii_hexdigit())
}
fn suffix_ok(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
fn sync_parent(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
fn atomic_json(path: &Path, value: &impl Serialize, replace: bool) -> io::Result<Vec<u8>> {
    let bytes = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(invalid("batch state exceeds byte budget"));
    }
    let parent = path
        .parent()
        .ok_or_else(|| invalid("missing state directory"))?;
    let mut temp = tempfile::Builder::new()
        .prefix(".metaxtract-batch-")
        .tempfile_in(parent)?;
    temp.write_all(&bytes)?;
    temp.as_file().sync_all()?;
    if replace {
        temp.persist(path).map_err(|e| e.error)?;
    } else {
        temp.persist_noclobber(path).map_err(|e| e.error)?;
    }
    sync_parent(parent)?;
    Ok(bytes)
}
fn regular_state_file(path: &Path) -> io::Result<()> {
    let m = fs::symlink_metadata(path)?;
    if m.is_symlink() || !m.is_file() {
        return Err(invalid("batch state must be a regular file, not a link"));
    }
    Ok(())
}
fn read_json<T: serde::de::DeserializeOwned>(path: &Path, limit: usize) -> io::Result<T> {
    regular_state_file(path)?;
    serde_json::from_slice(&crate::read_bytes(path, limit)?).map_err(io::Error::other)
}
fn lock(directory: &Path) -> io::Result<File> {
    let path = directory.join("lock");
    if exists(&path)? {
        regular_state_file(&path)?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)?;
    file.try_lock().map_err(|e| {
        io::Error::other(format!(
            "batch job is already in use or cannot be locked: {e}"
        ))
    })?;
    Ok(file)
}
fn absolute(path: &Path) -> io::Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}
fn normalized_source(source: &BatchSource) -> io::Result<(PathBuf, FileStamp)> {
    let input = source.input.to_path()?;
    let root = ScanRoot::open(&input, SymlinkPolicy::Skip)?;
    if !root.is_single_file() {
        return Err(invalid("batch source must be one regular file"));
    }
    Ok((root.original.to_path()?, root.stamp.clone()))
}
fn output_name(input: &Path, suffix: &str, number: usize) -> io::Result<std::ffi::OsString> {
    let mut name = input
        .file_stem()
        .ok_or_else(|| invalid("source lacks filename"))?
        .to_owned();
    name.push(suffix);
    if number > 1 {
        name.push(format!("-{number}"));
    }
    if let Some(extension) = input.extension() {
        name.push(".");
        name.push(extension);
    }
    Ok(name)
}

/// Snapshot all regular files under a folder. Walk notices remain explicit skipped rows.
/// A discovery limit/cancellation returns an error rather than a silently partial selection.
pub fn collect_folder(
    root: &Path,
    max_files: usize,
    control: ScanControl,
) -> io::Result<Vec<BatchSource>> {
    if max_files == 0 || max_files > MAX_FILES {
        return Err(invalid("batch discovery limit must be 1..=10000"));
    }
    let root = ScanRoot::open(root, SymlinkPolicy::Skip)?;
    if root.is_single_file() {
        return Err(invalid("folder input must be a directory"));
    }
    let base = root.original.to_path()?;
    let options = WalkOptions {
        include_hidden: true,
        max_files: max_files as u64 + 1,
        max_entries: 100_000,
        max_directories: 20_000,
        ..Default::default()
    };
    let mut out = Vec::new();
    for entry in root.walk(options)? {
        control.checkpoint()?;
        if out.len() >= max_files {
            return Err(invalid("batch discovery limit reached; narrow the folder"));
        }
        match entry {
            WalkEntry::File(file) => {
                out.push(BatchSource::file(base.join(file.relative.to_path()?)))
            }
            WalkEntry::Notice {
                path,
                code,
                message,
            } => {
                if code.contains("limit") {
                    return Err(invalid(
                        "folder discovery was incomplete; narrow the folder",
                    ));
                }
                let path = path
                    .map(|p| p.to_path())
                    .transpose()?
                    .map(|p| base.join(p))
                    .unwrap_or_else(|| base.clone());
                let mut source = BatchSource::file(path);
                source.skip_reason = Some(format!("{code}: {message}"));
                out.push(source);
            }
        }
    }
    out.sort_by(|a, b| a.display.cmp(&b.display));
    Ok(out)
}

/// Resolve root-file search results through the scanner's reversible native paths.
/// Virtual members remain skipped rows and are never reopened as source files.
pub fn collect_search(
    case: &storage::CaseWorkspace,
    query: &storage::SearchQuery,
    source_root: &Path,
    max_files: usize,
    control: ScanControl,
) -> io::Result<Vec<BatchSource>> {
    if max_files == 0 || max_files > MAX_FILES {
        return Err(invalid("batch search limit must be 1..=10000"));
    }
    let revision = case.info()?.revision;
    let root = ScanRoot::open(source_root, SymlinkPolicy::Skip)?;
    let selected = root.original.to_path()?;
    let base = if root.is_single_file() {
        selected
            .parent()
            .ok_or_else(|| invalid("selected source has no parent"))?
            .to_path_buf()
    } else {
        selected.clone()
    };
    let mut cursor = None;
    let mut out = Vec::new();
    loop {
        control.checkpoint()?;
        let page = case.search_records(query, cursor.as_ref(), 128)?;
        for header in page.items {
            control.checkpoint()?;
            if out.len() >= max_files {
                return Err(invalid("batch search limit reached; narrow the search"));
            }
            let record = case
                .record(header.id)?
                .ok_or_else(|| invalid("search record disappeared"))?;
            let mut source = BatchSource::file(&selected);
            source.display = record.source.path.to_string();
            if record.source.kind != SourceKind::File || !record.source.path.nested().is_empty() {
                source.skip_reason =
                    Some("Virtual member requires a separately verified source file".into());
            } else {
                match root.open_evidence(record.source.path.root_path()) {
                    Ok(opened) => {
                        source.input =
                            NativePath::from_path(&base.join(opened.relative.to_path()?));
                        source.expected_sha256 = record
                            .digests
                            .iter()
                            .find(|d| d.algorithm == DigestAlgorithm::Sha256 && d.bytes.len() == 32)
                            .map(|d| hex(&d.bytes));
                        if source.expected_sha256.is_none() {
                            source.skip_reason = Some("Search record has no recorded SHA-256; select the current file explicitly".into());
                        }
                    }
                    Err(e) => {
                        source.skip_reason =
                            Some(format!("Recorded original cannot be reopened: {e}"))
                    }
                }
            }
            out.push(source);
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    if case.info()?.revision != revision {
        return Err(invalid(
            "case changed during batch selection; repeat the search",
        ));
    }
    Ok(out)
}

impl BatchJob {
    pub fn create(request: BatchRequest) -> io::Result<Self> {
        if request.sources.is_empty()
            || request.sources.len() > MAX_FILES
            || !suffix_ok(&request.suffix)
        {
            return Err(invalid("select 1..=10000 files and a safe filename suffix"));
        }
        // Validate native policy before any outputs can be written.
        if request.options.sanitize_property_mask == 0
            || request.options.sanitize_property_mask > 63
        {
            return Err(invalid("select supported property groups"));
        }
        sanitize::ImagePolicy {
            version: request.options.sanitize_image_policy_version,
            mask: request.options.sanitize_image_mask,
        }
        .validate()?;
        let output = absolute(&request.output_directory)?;
        if exists(&output)? && fs::symlink_metadata(&output)?.is_symlink() {
            return Err(invalid("output directory must not be a symbolic link"));
        }
        fs::create_dir_all(&output)?;
        let output_root = ScanRoot::open(&output, SymlinkPolicy::Skip)?;
        if output_root.is_single_file() {
            return Err(invalid("output must be a directory"));
        }
        let output = output_root.original.to_path()?;
        let mut names = BTreeSet::new();
        for (index, entry) in fs::read_dir(&output)?.take(100_001).enumerate() {
            names.insert(entry?.file_name().to_string_lossy().to_lowercase());
            if index >= 100_000 {
                return Err(invalid("output directory inventory exceeds batch budget"));
            }
        }
        let mut identities = BTreeSet::new();
        let mut items = Vec::with_capacity(request.sources.len());
        for (id, mut source) in request.sources.into_iter().enumerate() {
            let mut item = BatchItem {
                id,
                source: source.clone(),
                output: None,
                output_display: None,
                planned_identity: None,
                state: ItemState::Pending,
                attempts: 0,
                message: None,
                receipt_sha256: None,
            };
            if let Some(reason) = &source.skip_reason {
                item.state = ItemState::Skipped;
                item.message = Some(reason.clone());
            } else {
                match normalized_source(&source) {
                    Ok((input, stamp)) => {
                        source.input = NativePath::from_path(&input);
                        item.source = source;
                        item.planned_identity = Some(stamp.clone());
                        if !identities.insert((stamp.device, stamp.file_id)) {
                            item.state = ItemState::Skipped;
                            item.message = Some("Duplicate source file or hard link".into());
                        } else {
                            let mut number = 1;
                            loop {
                                let name = output_name(&input, &request.suffix, number)?;
                                let destination = output.join(&name);
                                let occupied = names
                                    .contains(&name.to_string_lossy().to_lowercase())
                                    || exists(&destination)?;
                                if !occupied {
                                    names.insert(name.to_string_lossy().to_lowercase());
                                    item.output_display =
                                        Some(destination.to_string_lossy().into_owned());
                                    item.output = Some(NativePath::from_path(&destination));
                                    break;
                                }
                                if request.collision == CollisionPolicy::Skip {
                                    item.state = ItemState::Skipped;
                                    item.message = Some(
                                        "Output filename collision; existing file preserved".into(),
                                    );
                                    break;
                                }
                                number += 1;
                                if number > 100_000 {
                                    return Err(invalid("too many output filename collisions"));
                                }
                            }
                        }
                    }
                    Err(e) => {
                        if let Ok(path) = source.input.to_path().and_then(|p| absolute(&p)) {
                            item.source.input = NativePath::from_path(&path);
                        }
                        item.state = ItemState::Failed;
                        item.message = Some(e.to_string());
                    }
                }
            }
            items.push(item);
        }
        let directory = absolute(&request.job_directory)?;
        if directory == output {
            return Err(invalid(
                "job state directory must differ from output directory",
            ));
        }
        fs::create_dir(&directory)?;
        let directory = directory.canonicalize()?;
        let job_lock = lock(&directory)?;
        fs::create_dir(directory.join("receipts"))?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let id = digest(format!("{}:{now}:{}", directory.display(), std::process::id()).as_bytes());
        let manifest = BatchManifest { schema: 1, job_id: id, output_directory: NativePath::from_path(&output), output_device: output_root.stamp.device, output_file_id: output_root.stamp.file_id, suffix: request.suffix, collision: request.collision, allow_signature_invalidation: request.allow_signature_invalidation, options: request.options, items, sequence: 0, stopped: None,
            scope: "Verified metadata-removal copies only. Visible content, profiles, retained fields and nested metadata may disclose information. Manifests, journals and receipts retain source paths and hashes; store them as sensitive case data.".into() };
        atomic_json(&directory.join("manifest.json"), &manifest, false)?;
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(directory.join("journal.jsonl"))?
            .sync_all()?;
        sync_parent(&directory)?;
        let mut job = Self {
            directory,
            manifest,
            _lock: job_lock,
        };
        job.validate()?;
        job.persist("created", None)?;
        Ok(job)
    }
    pub fn manifest(&self) -> &BatchManifest {
        &self.manifest
    }
    pub fn directory(&self) -> &Path {
        &self.directory
    }
    pub fn receipt_path(&self, id: usize) -> PathBuf {
        self.directory
            .join("receipts")
            .join(format!("{id:06}.json"))
    }
    pub fn open(directory: &Path) -> io::Result<Self> {
        Self::open_with_control(directory, ScanControl::new())
    }
    pub fn open_with_control(directory: &Path, control: ScanControl) -> io::Result<Self> {
        if fs::symlink_metadata(directory)?.is_symlink() {
            return Err(invalid("job directory must not be a symbolic link"));
        }
        let directory = directory.canonicalize()?;
        let job_lock = lock(&directory)?;
        let manifest: BatchManifest =
            read_json(&directory.join("manifest.json"), MAX_MANIFEST_BYTES)?;
        let mut job = Self {
            directory,
            manifest,
            _lock: job_lock,
        };
        job.validate()?;
        let path = job.directory.join("journal.jsonl");
        regular_state_file(&path)?;
        let journal = crate::read_bytes(&path, MAX_JOURNAL_BYTES)?;
        let mut valid_length = 0;
        let mut journal_sequence = 0;
        for line in journal.split_inclusive(|b| *b == b'\n') {
            if line.last() != Some(&b'\n') {
                break;
            }
            let entry: JournalEntry = serde_json::from_slice(line).map_err(io::Error::other)?;
            if entry.event.sequence != journal_sequence + 1 {
                return Err(invalid("batch journal sequence is damaged"));
            }
            journal_sequence = entry.event.sequence;
            if entry.event.sequence > job.manifest.sequence {
                if let Some(item) = entry.event.item {
                    let old = job
                        .manifest
                        .items
                        .get(item.id)
                        .ok_or_else(|| invalid("journal item escapes manifest"))?;
                    if old.source.input != item.source.input || old.output != item.output {
                        return Err(invalid("journal changes planned source or destination"));
                    }
                    let id = item.id;
                    job.manifest.items[id] = item;
                }
                job.manifest.stopped = entry.stopped;
                job.manifest.sequence = entry.event.sequence;
            }
            valid_length += line.len();
        }
        if journal_sequence < job.manifest.sequence {
            return Err(invalid("batch journal is shorter than its manifest"));
        }
        if valid_length < journal.len() {
            let file = OpenOptions::new().write(true).open(&path)?;
            file.set_len(valid_length as u64)?;
            file.sync_all()?;
        }
        for item in &mut job.manifest.items {
            if item.state == ItemState::Succeeded {
                item.state = ItemState::Unverified;
            }
            if item.state == ItemState::Running {
                item.state = ItemState::Pending;
                item.message = Some(
                    "Interrupted before a committed receipt; existing outputs will be preserved"
                        .into(),
                );
            }
        }
        job.validate()?;
        job.verify_completed(control)?;
        Ok(job)
    }
    fn validate(&self) -> io::Result<()> {
        let m = &self.manifest;
        sanitize::ImagePolicy {
            version: m.options.sanitize_image_policy_version,
            mask: m.options.sanitize_image_mask,
        }
        .validate()?;
        if !(1..=63).contains(&m.options.sanitize_property_mask) {
            return Err(invalid("unsupported persisted document property policy"));
        }
        if m.schema != 1
            || !valid_digest(&m.job_id)
            || m.items.is_empty()
            || m.items.len() > MAX_FILES
            || !suffix_ok(&m.suffix)
        {
            return Err(invalid("invalid batch manifest"));
        }
        let parent = m.output_directory.to_path()?;
        let mut outputs = BTreeSet::new();
        for (id, item) in m.items.iter().enumerate() {
            if id != item.id
                || item
                    .source
                    .expected_sha256
                    .as_ref()
                    .is_some_and(|d| !valid_digest(d))
                || item
                    .receipt_sha256
                    .as_ref()
                    .is_some_and(|d| !valid_digest(d))
            {
                return Err(invalid("invalid batch item identity or digest"));
            }
            if let Some(output) = &item.output {
                let output = output.to_path()?;
                if !output.is_absolute()
                    || output.parent() != Some(parent.as_path())
                    || !outputs.insert(output.clone())
                    || output == item.source.input.to_path()?
                {
                    return Err(invalid("batch destination is unsafe or duplicated"));
                }
            }
        }
        Ok(())
    }
    fn persist(&mut self, kind: &str, id: Option<usize>) -> io::Result<BatchEvent> {
        self.manifest.sequence = self
            .manifest
            .sequence
            .checked_add(1)
            .ok_or_else(|| invalid("batch journal sequence overflow"))?;
        let event = BatchEvent {
            sequence: self.manifest.sequence,
            kind: kind.into(),
            item: id.map(|i| self.manifest.items[i].clone()),
            summary: self.manifest.summary(),
        };
        let entry = JournalEntry {
            event: event.clone(),
            stopped: self.manifest.stopped,
        };
        let mut line = serde_json::to_vec(&entry).map_err(io::Error::other)?;
        line.push(b'\n');
        let path = self.directory.join("journal.jsonl");
        regular_state_file(&path)?;
        let mut file = OpenOptions::new().append(true).open(&path)?;
        if file.metadata()?.len().saturating_add(line.len() as u64) > MAX_JOURNAL_BYTES as u64 {
            return Err(invalid(
                "batch journal byte budget reached; preserve this job and start another",
            ));
        }
        file.write_all(&line)?;
        file.sync_all()?;
        atomic_json(&self.directory.join("manifest.json"), &self.manifest, true)?;
        Ok(event)
    }
    fn check_output_directory(&self) -> io::Result<()> {
        let root = ScanRoot::open(
            self.manifest.output_directory.to_path()?,
            SymlinkPolicy::Skip,
        )?;
        if root.is_single_file()
            || root.stamp.device != self.manifest.output_device
            || root.stamp.file_id != self.manifest.output_file_id
        {
            return Err(invalid("output directory identity changed"));
        }
        Ok(())
    }
    fn hash_file(&self, path: &Path, control: &ScanControl) -> io::Result<(String, u64)> {
        let root = ScanRoot::open(path, SymlinkPolicy::Skip)?;
        if !root.is_single_file() {
            return Err(invalid("receipt input/output is not a regular file"));
        }
        let input = root.original.to_path()?;
        let relative = root
            .relative_to_root(&input)
            .ok_or_else(|| invalid("receipt file has no relative name"))?;
        let mut file = root.open_file(&relative, SymlinkPolicy::Skip)?;
        let mut options = self.manifest.options.hash.clone();
        options.sha256 = true;
        options.blake3 = false;
        let hashes = hash_evidence(&mut file, &options, || control.checkpoint())?;
        if !hashes.stable {
            return Err(invalid("receipt file changed during verification"));
        }
        let digest = hashes
            .digests
            .iter()
            .find(|d| d.algorithm == DigestAlgorithm::Sha256)
            .ok_or_else(|| invalid("missing receipt verification SHA-256"))?;
        Ok((hex(&digest.bytes), hashes.bytes_read))
    }
    fn verify_receipt(&self, id: usize, control: &ScanControl) -> io::Result<()> {
        let item = &self.manifest.items[id];
        let expected = item
            .receipt_sha256
            .as_ref()
            .ok_or_else(|| invalid("receipt was not committed; output requires review"))?;
        let path = self.receipt_path(id);
        regular_state_file(&path)?;
        let bytes = crate::read_bytes(&path, MAX_RECEIPT_BYTES)?;
        if digest(&bytes) != *expected {
            return Err(invalid("completed receipt digest changed"));
        }
        let receipt: BatchReceipt = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if receipt.schema != 1
            || receipt.job_id != self.manifest.job_id
            || receipt.item_id != id
            || receipt.input != item.source.input
            || Some(&receipt.copy.output) != item.output.as_ref()
            || receipt.allow_signature_invalidation != self.manifest.allow_signature_invalidation
            || !receipt.copy.original_unchanged
        {
            return Err(invalid("completed receipt does not match its job/item"));
        }
        let source_root = ScanRoot::open(item.source.input.to_path()?, SymlinkPolicy::Skip)?;
        let output_root = ScanRoot::open(receipt.copy.output.to_path()?, SymlinkPolicy::Skip)?;
        if source_root.stamp.device == output_root.stamp.device
            && source_root.stamp.file_id == output_root.stamp.file_id
        {
            return Err(invalid("completed copy is a hard link to its original"));
        }
        let original = self.hash_file(&item.source.input.to_path()?, control)?;
        let output = self.hash_file(&receipt.copy.output.to_path()?, control)?;
        if original != (receipt.copy.original_sha256, receipt.copy.original_bytes)
            || output != (receipt.copy.output_sha256, receipt.copy.output_bytes)
        {
            return Err(invalid(
                "completed original or output no longer matches receipt",
            ));
        }
        Ok(())
    }
    pub fn verify_completed(&mut self, control: ScanControl) -> io::Result<BatchSummary> {
        self.check_output_directory()?;
        for item in &mut self.manifest.items {
            if item.state == ItemState::Succeeded || item.receipt_sha256.is_some() {
                item.state = ItemState::Unverified;
            }
        }
        for id in 0..self.manifest.items.len() {
            if !matches!(
                self.manifest.items[id].state,
                ItemState::Succeeded | ItemState::Unverified
            ) {
                continue;
            }
            if control.reason().is_some() {
                self.manifest.items[id].state = ItemState::Unverified;
                self.manifest.stopped = control.reason();
                self.persist("verification_stopped", Some(id))?;
                break;
            }
            match self.verify_receipt(id, &control) {
                Ok(()) => {
                    self.manifest.items[id].state = ItemState::Succeeded;
                    self.manifest.items[id].message =
                        Some("Original, copy and receipt reverified".into());
                }
                Err(e) if control.reason().is_some() => {
                    self.manifest.items[id].state = ItemState::Unverified;
                    self.manifest.stopped = control.reason();
                    self.manifest.items[id].message = Some(e.to_string());
                }
                Err(e) => {
                    self.manifest.items[id].state = ItemState::Failed;
                    self.manifest.items[id].message = Some(format!(
                        "Completed copy verification failed; files preserved: {e}"
                    ));
                }
            }
            self.persist("verified", Some(id))?;
        }
        Ok(self.manifest.summary())
    }
    /// Sequential files keep the existing worker isolation and source/output checks intact.
    /// Cancellation is cooperative; a copy already published receives its receipt before stopping.
    pub fn run(
        &mut self,
        control: ScanControl,
        retry_failed: bool,
        mut on_event: impl FnMut(BatchEvent),
    ) -> io::Result<BatchSummary> {
        self.verify_completed(control.clone())?;
        self.manifest.stopped = control.reason();
        on_event(self.persist("started", None)?);
        for id in 0..self.manifest.items.len() {
            if control.reason().is_some() {
                break;
            }
            let state = self.manifest.items[id].state;
            if !(matches!(state, ItemState::Pending | ItemState::Cancelled)
                || retry_failed && state == ItemState::Failed)
            {
                continue;
            }
            self.check_output_directory()?;
            self.manifest.items[id].state = ItemState::Running;
            self.manifest.items[id].attempts = self.manifest.items[id].attempts.saturating_add(1);
            self.manifest.items[id].message = None;
            on_event(self.persist("file_started", Some(id))?);
            let result = self.copy_one(id, &control);
            match result {
                Ok(receipt) => {
                    let envelope = BatchReceipt {
                        schema: 1,
                        job_id: self.manifest.job_id.clone(),
                        item_id: id,
                        input: self.manifest.items[id].source.input.clone(),
                        allow_signature_invalidation: self.manifest.allow_signature_invalidation,
                        copy: receipt,
                    };
                    let bytes = atomic_json(&self.receipt_path(id), &envelope, false)?;
                    self.manifest.items[id].receipt_sha256 = Some(digest(&bytes));
                    self.manifest.items[id].state = ItemState::Succeeded;
                    self.manifest.items[id].message =
                        Some("Verified copy and receipt published".into());
                }
                Err(e) => {
                    self.manifest.items[id].state = if control.reason().is_some() {
                        ItemState::Cancelled
                    } else {
                        ItemState::Failed
                    };
                    self.manifest.items[id].message = Some(e.to_string());
                }
            }
            on_event(self.persist("file_finished", Some(id))?);
        }
        self.manifest.stopped = control.reason();
        on_event(self.persist(
            if self.manifest.stopped.is_some() {
                "stopped"
            } else {
                "finished"
            },
            None,
        )?);
        Ok(self.manifest.summary())
    }
    fn copy_one(&self, id: usize, control: &ScanControl) -> io::Result<sanitize::SanitizedCopy> {
        control.checkpoint()?;
        let item = &self.manifest.items[id];
        let output = item
            .output
            .as_ref()
            .ok_or_else(|| {
                invalid("no planned destination; create a new job after fixing selection")
            })?
            .to_path()?;
        if exists(&output)? || exists(&self.receipt_path(id))? {
            return Err(invalid(
                "destination or receipt already exists; preserved without overwrite",
            ));
        }
        let (input, stamp) = normalized_source(&item.source)?;
        if item
            .planned_identity
            .as_ref()
            .is_some_and(|old| old != &stamp)
        {
            return Err(invalid(
                "source identity changed since planning; select it in a new job",
            ));
        }
        if let Some(expected) = &item.source.expected_sha256
            && self.hash_file(&input, control)?.0 != *expected
        {
            return Err(invalid(
                "source differs from the selected search record SHA-256",
            ));
        }
        let mut request = sanitize::SanitizeRequest::new(input, output);
        request.allow_signature_invalidation = self.manifest.allow_signature_invalidation;
        request.options = self.manifest.options.clone();
        sanitize::create_copy(&request, control.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn setup() -> (tempfile::TempDir, BatchJob) {
        let temp = tempfile::tempdir().unwrap();
        let input = temp.path().join("original.png");
        fs::write(&input, b"original test bytes").unwrap();
        let mut request = BatchRequest::new(temp.path().join("job"), temp.path().join("out"));
        request.sources.push(BatchSource::file(input));
        (temp, BatchJob::create(request).unwrap())
    }
    // State-layer fixture only: production always obtains this from create_copy.
    fn committed(job: &mut BatchJob) {
        let input = job.manifest.items[0].source.input.to_path().unwrap();
        let output = job.manifest.items[0]
            .output
            .as_ref()
            .unwrap()
            .to_path()
            .unwrap();
        let old = fs::read(&input).unwrap();
        fs::write(&output, b"verified output fixture").unwrap();
        let new = fs::read(&output).unwrap();
        let receipt = BatchReceipt {
            schema: 1,
            job_id: job.manifest.job_id.clone(),
            item_id: 0,
            input: NativePath::from_path(&input),
            allow_signature_invalidation: false,
            copy: sanitize::SanitizedCopy {
                output: NativePath::from_path(&output),
                output_display: output.display().to_string(),
                format: "state-layer-fixture".into(),
                original_sha256: digest(&old),
                output_sha256: digest(&new),
                original_bytes: old.len() as u64,
                output_bytes: new.len() as u64,
                original_unchanged: true,
                rendering_sha256: digest(b"render"),
                removed_metadata_blocks: 1,
                removed_trailing_bytes: 0,
                warnings: vec![],
                policy: "test state persistence only".into(),
                image_policy: None,
                verification: sanitize::CopyVerification {
                    before_observations: 1,
                    after_observations: 0,
                    removed_or_changed_fields: vec![],
                    retained_fields: vec![],
                    new_or_changed_fields: vec![],
                    field_lists_truncated: false,
                    scope: "state-layer fixture".into(),
                },
            },
        };
        let bytes = atomic_json(&job.receipt_path(0), &receipt, false).unwrap();
        job.manifest.items[0].receipt_sha256 = Some(digest(&bytes));
        job.manifest.items[0].state = ItemState::Succeeded;
        job.persist("file_finished", Some(0)).unwrap();
    }
    #[test]
    fn persisted_image_policy_is_validated_and_legacy_defaults_are_preserved() {
        let (_temporary, mut job) = setup();
        job.manifest.options.sanitize_image_mask = 0;
        assert!(job.validate().is_err());
        job.manifest.options.sanitize_image_mask = 8;
        job.manifest.options.sanitize_image_policy_version = 99;
        assert!(job.validate().is_err());
        job.manifest.options.sanitize_image_policy_version = 1;
        let mut saved = serde_json::to_value(&job.manifest).unwrap();
        saved["options"]
            .as_object_mut()
            .unwrap()
            .remove("sanitize_image_mask");
        saved["options"]
            .as_object_mut()
            .unwrap()
            .remove("sanitize_image_policy_version");
        let legacy: BatchManifest = serde_json::from_value(saved).unwrap();
        assert_eq!(legacy.options.sanitize_image_mask, 8);
        assert_eq!(legacy.options.sanitize_image_policy_version, 1);
        assert_eq!(legacy.options.sanitize_property_mask, 63);
    }
    #[test]
    fn collision_numbering_duplicates_and_existing_files_are_preserved() {
        collision_case(false);
    }
    #[cfg(unix)]
    #[test]
    fn collision_numbering_resolves_parent_directory_aliases() {
        collision_case(true);
    }
    fn collision_case(with_parent_alias: bool) {
        let temp = tempfile::tempdir().unwrap();
        let input = temp.path().join("photo.png");
        fs::write(&input, b"original").unwrap();
        let out = temp.path().join("out");
        fs::create_dir(&out).unwrap();
        fs::write(out.join("photo-sanitized.png"), b"keep").unwrap();
        let requested_out = out.clone();
        #[cfg(unix)]
        let requested_out = if with_parent_alias {
            let alias = temp.path().join("directory-alias");
            std::os::unix::fs::symlink(temp.path(), &alias).unwrap();
            alias.join("out")
        } else {
            requested_out
        };
        #[cfg(not(unix))]
        let _ = with_parent_alias;
        let mut request = BatchRequest::new(temp.path().join("job"), requested_out);
        request.sources = vec![BatchSource::file(&input), BatchSource::file(&input)];
        let job = BatchJob::create(request).unwrap();
        assert_eq!(
            job.manifest.items[0]
                .output
                .as_ref()
                .unwrap()
                .to_path()
                .unwrap(),
            out.canonicalize().unwrap().join("photo-sanitized-2.png")
        );
        assert_eq!(job.manifest.items[1].state, ItemState::Skipped);
        assert_eq!(fs::read(out.join("photo-sanitized.png")).unwrap(), b"keep");
    }
    #[test]
    fn job_lock_is_released_on_drop_and_completed_receipt_is_reverified() {
        let (_temp, mut job) = setup();
        committed(&mut job);
        let dir = job.directory.clone();
        assert!(BatchJob::open(&dir).is_err());
        drop(job);
        let job = BatchJob::open(&dir).unwrap();
        assert_eq!(job.manifest.summary().succeeded, 1);
        assert!(
            job.manifest.items[0]
                .message
                .as_ref()
                .unwrap()
                .contains("reverified")
        );
    }
    #[test]
    fn damaged_receipt_and_missing_output_never_count_as_success() {
        for damage_receipt in [false, true] {
            let (_temp, mut job) = setup();
            committed(&mut job);
            let dir = job.directory.clone();
            if damage_receipt {
                fs::write(job.receipt_path(0), b"{}").unwrap();
            } else {
                fs::remove_file(
                    job.manifest.items[0]
                        .output
                        .as_ref()
                        .unwrap()
                        .to_path()
                        .unwrap(),
                )
                .unwrap();
            }
            drop(job);
            let job = BatchJob::open(&dir).unwrap();
            assert_eq!(job.manifest.summary().succeeded, 0);
            assert_eq!(job.manifest.summary().failed, 1);
        }
    }
    #[test]
    fn restoring_exact_committed_copy_recovers_without_recreating_or_retrying_it() {
        let (_temp, mut job) = setup();
        committed(&mut job);
        let output = job.manifest.items[0]
            .output
            .as_ref()
            .unwrap()
            .to_path()
            .unwrap();
        let saved = fs::read(&output).unwrap();
        fs::remove_file(&output).unwrap();
        assert_eq!(job.verify_completed(ScanControl::new()).unwrap().failed, 1);
        fs::write(&output, saved).unwrap();
        assert_eq!(
            job.verify_completed(ScanControl::new()).unwrap().succeeded,
            1
        );
        assert_eq!(job.manifest.items[0].attempts, 0);
    }
    #[test]
    fn changed_original_is_reported_and_completed_output_remains_untouched() {
        let (_temp, mut job) = setup();
        committed(&mut job);
        let output = job.manifest.items[0]
            .output
            .as_ref()
            .unwrap()
            .to_path()
            .unwrap();
        let old_copy = fs::read(&output).unwrap();
        fs::write(
            job.manifest.items[0].source.input.to_path().unwrap(),
            b"changed original",
        )
        .unwrap();
        let dir = job.directory.clone();
        drop(job);
        let mut job = BatchJob::open(&dir).unwrap();
        assert_eq!(job.manifest.summary().failed, 1);
        let summary = job.run(ScanControl::new(), true, |_| {}).unwrap();
        assert_eq!(summary.succeeded, 0);
        assert_eq!(summary.failed, 1);
        assert_eq!(fs::read(&output).unwrap(), old_copy);
    }
    #[test]
    fn sequenced_journal_recovers_stale_snapshot_and_discards_only_torn_tail() {
        let (_temp, mut job) = setup();
        let stale = serde_json::to_vec_pretty(job.manifest()).unwrap();
        committed(&mut job);
        let path = job.directory.clone();
        fs::write(path.join("manifest.json"), stale).unwrap();
        OpenOptions::new()
            .append(true)
            .open(path.join("journal.jsonl"))
            .unwrap()
            .write_all(b"{\"interrupted")
            .unwrap();
        drop(job);
        let job = BatchJob::open(&path).unwrap();
        assert_eq!(job.manifest.summary().succeeded, 1);
        assert_eq!(
            fs::read(path.join("journal.jsonl")).unwrap().last(),
            Some(&b'\n')
        );
    }
    #[test]
    fn cancellation_before_and_during_item_keeps_pending_range_explicit() {
        let (_temp, mut job) = setup();
        let control = ScanControl::new();
        control.cancel();
        let summary = job.run(control, false, |_| {}).unwrap();
        assert_eq!(summary.pending, 1);
        assert_eq!(summary.stopped, Some(StopReason::Cancelled));
        let control = ScanControl::new();
        let cancel = control.clone();
        let summary = job
            .run(control, false, |event| {
                if event.kind == "file_started" {
                    cancel.cancel();
                }
            })
            .unwrap();
        assert_eq!(summary.cancelled, 1);
        assert_eq!(summary.succeeded, 0);
        assert!(
            !job.manifest.items[0]
                .output
                .as_ref()
                .unwrap()
                .to_path()
                .unwrap()
                .exists()
        );
    }
    #[test]
    fn uncommitted_output_is_preserved_after_interruption() {
        let (_temp, mut job) = setup();
        let output = job.manifest.items[0]
            .output
            .as_ref()
            .unwrap()
            .to_path()
            .unwrap();
        job.manifest.items[0].state = ItemState::Running;
        job.persist("file_started", Some(0)).unwrap();
        fs::write(&output, b"uncommitted output").unwrap();
        let dir = job.directory.clone();
        drop(job);
        let mut job = BatchJob::open(&dir).unwrap();
        let summary = job.run(ScanControl::new(), false, |_| {}).unwrap();
        assert_eq!(summary.failed, 1);
        assert_eq!(summary.succeeded, 0);
        assert_eq!(fs::read(output).unwrap(), b"uncommitted output");
    }
    #[test]
    fn completed_copy_cannot_be_replaced_with_a_hardlink_to_original() {
        let (_temp, mut job) = setup();
        let input = job.manifest.items[0].source.input.to_path().unwrap();
        fs::write(&input, b"verified output fixture").unwrap();
        committed(&mut job);
        let output = job.manifest.items[0]
            .output
            .as_ref()
            .unwrap()
            .to_path()
            .unwrap();
        fs::remove_file(&output).unwrap();
        fs::hard_link(&input, &output).unwrap();
        let dir = job.directory.clone();
        drop(job);
        let job = BatchJob::open(&dir).unwrap();
        assert_eq!(job.manifest.summary().succeeded, 0);
        assert_eq!(job.manifest.summary().failed, 1);
        assert!(
            job.manifest.items[0]
                .message
                .as_ref()
                .unwrap()
                .contains("hard link")
        );
    }
    #[test]
    fn folder_discovery_is_cancellable_and_never_silently_truncates() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("a"), b"a").unwrap();
        fs::write(temp.path().join("b"), b"b").unwrap();
        assert!(collect_folder(temp.path(), 1, ScanControl::new()).is_err());
        assert_eq!(
            collect_folder(temp.path(), 2, ScanControl::new())
                .unwrap()
                .len(),
            2
        );
        let control = ScanControl::new();
        control.cancel();
        assert!(collect_folder(temp.path(), 2, control).is_err());
    }
    #[cfg(unix)]
    #[test]
    fn symlinks_are_skipped_and_hardlinks_deduplicated() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let input = temp.path().join("a.png");
        fs::write(&input, b"source").unwrap();
        fs::hard_link(&input, temp.path().join("b.png")).unwrap();
        symlink(&input, temp.path().join("c.png")).unwrap();
        let mut request = BatchRequest::new(temp.path().join("job"), temp.path().join("out"));
        request.sources = vec![
            BatchSource::file(input),
            BatchSource::file(temp.path().join("b.png")),
            BatchSource::file(temp.path().join("c.png")),
        ];
        let job = BatchJob::create(request).unwrap();
        assert_eq!(job.manifest.summary().pending, 1);
        assert_eq!(job.manifest.summary().skipped, 1);
        assert_eq!(job.manifest.summary().failed, 1);
    }
}
