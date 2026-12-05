//! Full-content incremental inventories. New inventories live in a paged, core-owned
//! SQLite sidecar; version-one inline receipts remain readable.
use super::{FileStamp, NativePath, ScanOptions, ScanRoot, ScannedFile, codec};
use crate::schema::{ContentDigest, DigestAlgorithm};
use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io,
    path::Path,
    sync::{Arc, Mutex},
};

const PAGE_SIZE: usize = 128;
const ENTRY_BUDGET: usize = 512 * 1024;
const PAGE_BYTE_BUDGET: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct InventoryEntry {
    pub relative: NativePath,
    pub stamp: FileStamp,
    pub digests: Vec<ContentDigest>,
}

#[derive(Debug)]
struct InventoryDisk {
    connection: Mutex<rusqlite::Connection>,
    _temporary: Option<tempfile::NamedTempFile>,
    writable: bool,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ScanInventory {
    pub version: u32,
    pub root: NativePath,
    pub root_device: u64,
    pub root_file_id: u64,
    pub engine: String,
    pub options_sha256: String,
    pub complete: bool,
    /// Legacy version-one inline entries. New inventories leave this empty.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub files: BTreeMap<String, InventoryEntry>,
    pub cache_hits: u64,
    #[serde(default)]
    pub entry_count: u64,
    #[serde(default)]
    pub unverified_files: u64,
    #[serde(default)]
    pub coverage_reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// Seal stored in the case audit receipt; protects the sidecar rows as a set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_sha256: Option<String>,
    #[serde(skip)]
    disk: Option<Arc<InventoryDisk>>,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct IncrementalSummary {
    pub baseline: String,
    pub added: u64,
    pub changed: u64,
    pub replaced: u64,
    pub unchanged: u64,
    pub removed: u64,
    pub unverified: u64,
    pub cache_hits: u64,
    pub baseline_compatible: bool,
    pub comparison_complete: bool,
    pub changes: Vec<(String, String)>,
    pub changes_truncated: bool,
    #[serde(default)]
    pub baseline_files: u64,
    #[serde(default)]
    pub current_files: u64,
    #[serde(default)]
    pub coverage_reasons: Vec<String>,
}

pub(super) fn open_paged_database(path: &Path, kind: &str) -> io::Result<rusqlite::Connection> {
    if path
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        return Err(io::Error::other("paged journal cannot be a symbolic link"));
    }
    let conn = rusqlite::Connection::open(path).map_err(io::Error::other)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(io::Error::other)?;
    let application: i64 = conn
        .pragma_query_value(None, "application_id", |r| r.get(0))
        .map_err(io::Error::other)?;
    let tables: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )
        .map_err(io::Error::other)?;
    const APPLICATION_ID: i64 = 0x4d585047;
    if application != APPLICATION_ID && (application != 0 || tables != 0) {
        return Err(io::Error::other(
            "database is not a MetaXtract paged journal",
        ));
    }
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA cache_size=-2048; PRAGMA temp_store=FILE; PRAGMA mmap_size=0;").map_err(io::Error::other)?;
    if application == 0 {
        conn.pragma_update(None, "application_id", APPLICATION_ID)
            .map_err(io::Error::other)?;
    }
    let _ = conn.set_limit(
        rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH,
        (ENTRY_BUDGET + 1024 * 1024) as i32,
    );
    conn.execute_batch("CREATE TABLE IF NOT EXISTS paged_journal_kind(kind TEXT NOT NULL);")
        .map_err(io::Error::other)?;
    let existing: Option<String> = conn
        .query_row("SELECT kind FROM paged_journal_kind", [], |r| r.get(0))
        .optional()
        .map_err(io::Error::other)?;
    match existing {
        Some(existing) if existing != kind => {
            return Err(io::Error::other("paged journal feature mismatch"));
        }
        None => {
            conn.execute("INSERT INTO paged_journal_kind(kind) VALUES(?1)", [kind])
                .map_err(io::Error::other)?;
        }
        _ => {}
    }
    Ok(conn)
}
fn open_disk(path: &Path) -> io::Result<rusqlite::Connection> {
    let conn = open_paged_database(path, "inventory")?;
    conn.execute_batch("CREATE TABLE IF NOT EXISTS inventory_meta(version INTEGER NOT NULL);
        INSERT INTO inventory_meta SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM inventory_meta);
        CREATE TABLE IF NOT EXISTS inventories(id INTEGER PRIMARY KEY,identity BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS inventory_entries(inventory INTEGER NOT NULL,path TEXT NOT NULL,data BLOB NOT NULL,sha256 BLOB NOT NULL,PRIMARY KEY(inventory,path),FOREIGN KEY(inventory) REFERENCES inventories(id));").map_err(io::Error::other)?;
    let version: i64 = conn
        .query_row("SELECT version FROM inventory_meta", [], |r| r.get(0))
        .map_err(io::Error::other)?;
    if version != 1 {
        return Err(io::Error::other("unsupported inventory journal version"));
    }
    Ok(conn)
}

impl ScanInventory {
    /// A temporary disk inventory, suitable for comparisons within this process.
    /// Persisted case receipts must use `new_disk` and reattach the same sidecar.
    pub fn new(root: &ScanRoot, options: &ScanOptions, engine: &str) -> io::Result<Self> {
        let temporary = tempfile::NamedTempFile::new()?;
        let connection = open_disk(temporary.path())?;
        Self::create(root, options, engine, connection, Some(temporary))
    }

    pub fn new_disk(
        root: &ScanRoot,
        options: &ScanOptions,
        engine: &str,
        path: impl AsRef<Path>,
    ) -> io::Result<Self> {
        Self::create(root, options, engine, open_disk(path.as_ref())?, None)
    }

    fn create(
        root: &ScanRoot,
        options: &ScanOptions,
        engine: &str,
        connection: rusqlite::Connection,
        temporary: Option<tempfile::NamedTempFile>,
    ) -> io::Result<Self> {
        let digest = Sha256::digest(serde_json::to_vec(options).map_err(io::Error::other)?);
        let mut inventory = Self {
            version: 2,
            root: root.original.clone(),
            root_device: root.stamp.device,
            root_file_id: root.stamp.file_id,
            engine: engine.into(),
            options_sha256: super::walk::hex(&digest),
            complete: true,
            files: BTreeMap::new(),
            cache_hits: 0,
            entry_count: 0,
            unverified_files: 0,
            coverage_reasons: Vec::new(),
            journal_id: None,
            nonce: Some(
                connection
                    .query_row("SELECT lower(hex(randomblob(16)))", [], |r| r.get(0))
                    .map_err(io::Error::other)?,
            ),
            seal_sha256: None,
            disk: None,
        };
        connection
            .execute(
                "INSERT INTO inventories(identity) VALUES(?1)",
                [inventory.identity()?],
            )
            .map_err(io::Error::other)?;
        inventory.journal_id = Some(connection.last_insert_rowid() as u64);
        inventory.disk = Some(Arc::new(InventoryDisk {
            connection: Mutex::new(connection),
            _temporary: temporary,
            writable: true,
        }));
        Ok(inventory)
    }

    fn identity(&self) -> io::Result<Vec<u8>> {
        codec::encode(
            &(
                &self.root,
                self.root_device,
                self.root_file_id,
                &self.engine,
                &self.options_sha256,
                &self.nonce,
            ),
            ENTRY_BUDGET,
        )
    }

    /// Bind a receipt to the application-selected sidecar, never to a path from
    /// the receipt. A missing/corrupt/mismatched journal makes coverage unverified.
    pub fn attach_disk(&mut self, path: impl AsRef<Path>) -> io::Result<()> {
        if self.version == 1 {
            return Ok(());
        }
        self.disk = None;
        let attached = (|| {
            if self
                .nonce
                .as_ref()
                .is_none_or(|n| n.len() != 32 || !n.bytes().all(|b| b.is_ascii_hexdigit()))
                || self.seal_sha256.as_ref().is_none_or(|s| s.len() != 64)
            {
                return Err(io::Error::other("inventory receipt lacks a nonce or seal"));
            }
            if !path.as_ref().is_file() {
                return Err(io::Error::other("inventory sidecar is missing"));
            }
            let conn = open_disk(path.as_ref())?;
            // Keep one read snapshot through sealing and later comparison.
            conn.execute_batch("BEGIN DEFERRED")
                .map_err(io::Error::other)?;
            let id = self
                .journal_id
                .ok_or_else(|| io::Error::other("inventory receipt has no journal id"))?;
            let identity: Option<Vec<u8>> = conn
                .query_row("SELECT identity FROM inventories WHERE id=?1", [id], |r| {
                    r.get(0)
                })
                .optional()
                .map_err(io::Error::other)?;
            if identity.as_deref() != Some(self.identity()?.as_slice()) {
                return Err(io::Error::other("inventory sidecar identity mismatch"));
            }
            let count: u64 = conn
                .query_row(
                    "SELECT count(*) FROM inventory_entries WHERE inventory=?1",
                    [id],
                    |r| r.get(0),
                )
                .map_err(io::Error::other)?;
            if count != self.entry_count {
                return Err(io::Error::other("inventory sidecar row count mismatch"));
            }
            Ok(conn)
        })();
        let verified = match attached {
            Ok(connection) => {
                self.disk = Some(Arc::new(InventoryDisk {
                    connection: Mutex::new(connection),
                    _temporary: None,
                    writable: false,
                }));
                match self.content_seal() {
                    Ok(seal) if Some(&seal) == self.seal_sha256.as_ref() => Ok(()),
                    Ok(_) => Err(io::Error::other("inventory sidecar seal mismatch")),
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        };
        if let Err(error) = verified {
            self.disk = None;
            self.complete = false;
            self.reason(&format!("baseline_inventory_unavailable: {error}"));
        }
        Ok(())
    }

    /// Stream the complete sorted inventory into a receipt-bound SHA-256 seal.
    /// Call after all records and before persisting the case receipt.
    pub fn seal(&mut self) -> io::Result<()> {
        if let Some(disk) = &self.disk {
            let conn = disk
                .connection
                .lock()
                .map_err(|_| io::Error::other("inventory lock poisoned"))?;
            if disk.writable && !conn.is_autocommit() {
                conn.execute_batch("COMMIT").map_err(io::Error::other)?;
            }
        }
        self.seal_sha256 = Some(self.content_seal()?);
        Ok(())
    }
    fn content_seal(&self) -> io::Result<String> {
        if self.version == 2 && self.disk.is_none() {
            return Err(io::Error::other("inventory journal is not attached"));
        }
        let mut digest = Sha256::new();
        digest.update(b"MetaXtract complete inventory seal v1\0");
        let identity = self.identity()?;
        digest.update((identity.len() as u64).to_le_bytes());
        digest.update(identity);
        let mut after = None;
        let mut count = 0u64;
        loop {
            let page = self.page(after.as_deref(), PAGE_SIZE)?;
            if page.is_empty() {
                break;
            }
            for (path, entry) in page {
                let data = codec::encode(&entry, ENTRY_BUDGET)?;
                digest.update((path.len() as u64).to_le_bytes());
                digest.update(path.as_bytes());
                digest.update((data.len() as u64).to_le_bytes());
                digest.update(data);
                after = Some(path);
                count += 1;
            }
        }
        if count != self.file_count() {
            return Err(io::Error::other("inventory changed while sealing"));
        }
        digest.update(count.to_le_bytes());
        Ok(super::walk::hex(&digest.finalize()))
    }

    fn reason(&mut self, reason: &str) {
        if self.coverage_reasons.len() < 32 && !self.coverage_reasons.iter().any(|r| r == reason) {
            self.coverage_reasons.push(reason.into());
        }
    }

    pub fn record(&mut self, file: &ScannedFile) -> io::Result<()> {
        self.cache_hits += u64::from(file.cache_hit);
        let Some(hashes) = file.hashes.as_ref().filter(|h| {
            h.stable && !file.unstable && h.before == h.after && h.bytes_read == h.after.size_bytes
        }) else {
            return self.record_unverified(file, "content_not_fully_verified");
        };
        if !hashes
            .digests
            .iter()
            .any(|d| d.algorithm == DigestAlgorithm::Sha256 && d.bytes.len() == 32)
        {
            return self.record_unverified(file, "sha256_missing");
        }
        self.insert(
            &file.task.evidence_path.to_string(),
            &InventoryEntry {
                relative: file.task.relative.clone(),
                stamp: hashes.after.clone(),
                digests: hashes.digests.clone(),
            },
        )
    }

    fn record_unverified(&mut self, file: &ScannedFile, reason: &str) -> io::Result<()> {
        self.complete = false;
        self.unverified_files += 1;
        self.reason(reason);
        self.insert(
            &file.task.evidence_path.to_string(),
            &InventoryEntry {
                relative: file.task.relative.clone(),
                stamp: file.task.stamp.clone(),
                digests: Vec::new(),
            },
        )
    }

    fn insert(&mut self, path: &str, entry: &InventoryEntry) -> io::Result<()> {
        self.seal_sha256 = None;
        if let (Some(disk), Some(id)) = (&self.disk, self.journal_id) {
            let data = codec::encode(entry, ENTRY_BUDGET)?;
            let conn = disk
                .connection
                .lock()
                .map_err(|_| io::Error::other("inventory lock poisoned"))?;
            if !disk.writable {
                return Err(io::Error::other("attached baseline inventory is read only"));
            }
            if conn.is_autocommit() {
                conn.execute_batch("BEGIN IMMEDIATE")
                    .map_err(io::Error::other)?;
            }
            let added = conn.execute("INSERT OR IGNORE INTO inventory_entries(inventory,path,data,sha256) VALUES(?1,?2,?3,?4)", params![id, path, data, Sha256::digest(&data).as_slice()]).map_err(io::Error::other)?;
            if added > 0 && (self.entry_count + 1).is_multiple_of(128) {
                conn.execute_batch("COMMIT").map_err(io::Error::other)?;
            }
            drop(conn);
            if added == 0 {
                self.complete = false;
                self.reason("duplicate_inventory_path");
            } else {
                self.entry_count += 1;
            }
        } else {
            return Err(io::Error::other("inventory journal is not attached"));
        }
        Ok(())
    }

    pub fn file_count(&self) -> u64 {
        if self.version == 1 {
            self.files.len() as u64
        } else {
            self.entry_count
        }
    }

    /// At most 256 rows are returned; callers retain only the current page.
    pub fn page(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> io::Result<Vec<(String, InventoryEntry)>> {
        let limit = limit.clamp(1, 256);
        if self.version == 1 {
            return Ok(self
                .files
                .iter()
                .filter(|(p, _)| after.is_none_or(|a| p.as_str() > a))
                .take(limit)
                .map(|(p, e)| (p.clone(), e.clone()))
                .collect());
        }
        let (Some(disk), Some(id)) = (&self.disk, self.journal_id) else {
            return Ok(Vec::new());
        };
        let conn = disk
            .connection
            .lock()
            .map_err(|_| io::Error::other("inventory lock poisoned"))?;
        let mut query = conn.prepare("SELECT path,data,sha256 FROM inventory_entries WHERE inventory=?1 AND path>?2 ORDER BY path LIMIT ?3").map_err(io::Error::other)?;
        let mut rows = query
            .query(params![id, after.unwrap_or(""), limit])
            .map_err(io::Error::other)?;
        let mut out = Vec::with_capacity(limit);
        let mut retained = 0usize;
        while let Some(row) = rows.next().map_err(io::Error::other)? {
            let data: Vec<u8> = row.get(1).map_err(io::Error::other)?;
            if retained.saturating_add(data.len()) > PAGE_BYTE_BUDGET && !out.is_empty() {
                break;
            }
            retained += data.len();
            let digest: Vec<u8> = row.get(2).map_err(io::Error::other)?;
            if Sha256::digest(&data).as_slice() != digest {
                return Err(io::Error::other("inventory row checksum mismatch"));
            }
            out.push((
                row.get(0).map_err(io::Error::other)?,
                codec::decode(&data, ENTRY_BUDGET)?,
            ));
        }
        Ok(out)
    }

    fn lookup(&self, path: &str) -> io::Result<Option<InventoryEntry>> {
        if self.version == 1 {
            return Ok(self.files.get(path).cloned());
        }
        let (Some(disk), Some(id)) = (&self.disk, self.journal_id) else {
            return Ok(None);
        };
        let conn = disk
            .connection
            .lock()
            .map_err(|_| io::Error::other("inventory lock poisoned"))?;
        let row: Option<(Vec<u8>, Vec<u8>)> = conn
            .query_row(
                "SELECT data,sha256 FROM inventory_entries WHERE inventory=?1 AND path=?2",
                params![id, path],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(io::Error::other)?;
        row.map(|(data, digest)| {
            if Sha256::digest(&data).as_slice() != digest {
                return Err(io::Error::other("inventory row checksum mismatch"));
            }
            codec::decode(&data, ENTRY_BUDGET)
        })
        .transpose()
    }

    pub fn same_root(&self, other: &Self) -> bool {
        (1..=2).contains(&self.version)
            && (1..=2).contains(&other.version)
            && self.root == other.root
            && self.root_device == other.root_device
            && self.root_file_id == other.root_file_id
    }

    pub fn compare(&self, current: &Self, baseline: &str) -> io::Result<IncrementalSummary> {
        if !self.same_root(current) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "incremental baseline belongs to another root or root identity",
            ));
        }
        let compatible =
            self.engine == current.engine && self.options_sha256 == current.options_sha256;
        let readable = |i: &Self| i.version == 1 || i.disk.is_some();
        let complete =
            self.complete && current.complete && compatible && readable(self) && readable(current);
        let mut out = IncrementalSummary {
            baseline: baseline.into(),
            cache_hits: current.cache_hits,
            baseline_compatible: compatible,
            comparison_complete: complete,
            baseline_files: self.file_count(),
            current_files: current.file_count(),
            ..Default::default()
        };
        for reason in self
            .coverage_reasons
            .iter()
            .chain(&current.coverage_reasons)
        {
            if !out.coverage_reasons.contains(reason) {
                out.coverage_reasons.push(reason.clone());
            }
        }
        if !compatible {
            out.coverage_reasons
                .push("engine_or_options_changed".into());
        }
        if !complete && out.coverage_reasons.is_empty() {
            out.coverage_reasons
                .push("inventory_coverage_incomplete".into());
        }
        let mut after = None;
        loop {
            let page = current.page(after.as_deref(), PAGE_SIZE)?;
            if page.is_empty() {
                break;
            }
            for (path, entry) in page {
                let kind = match self.lookup(&path)? {
                    _ if !compatible || !verified_entry(&entry) => {
                        out.unverified += 1;
                        "unverified"
                    }
                    None if self.complete && readable(self) => {
                        out.added += 1;
                        "added"
                    }
                    None => {
                        out.unverified += 1;
                        "unverified"
                    }
                    Some(old) if !verified_entry(&old) => {
                        out.unverified += 1;
                        "unverified"
                    }
                    Some(old)
                        if old.stamp.device != entry.stamp.device
                            || old.stamp.file_id != entry.stamp.file_id =>
                    {
                        out.replaced += 1;
                        "replaced"
                    }
                    Some(old) if old.digests != entry.digests || old.stamp != entry.stamp => {
                        out.changed += 1;
                        "changed"
                    }
                    Some(_) => {
                        out.unchanged += 1;
                        "unchanged"
                    }
                };
                if kind != "unchanged" {
                    out.change(&path, kind);
                }
                after = Some(path);
            }
        }
        let mut after = None;
        loop {
            let page = self.page(after.as_deref(), PAGE_SIZE)?;
            if page.is_empty() {
                break;
            }
            for (path, _) in page {
                if current.lookup(&path)?.is_none() {
                    if complete {
                        out.removed += 1;
                        out.change(&path, "removed");
                    } else {
                        out.unverified += 1;
                    }
                }
                after = Some(path);
            }
        }
        if !readable(self) {
            out.unverified = out.unverified.max(self.file_count());
        }
        if !readable(current) {
            out.unverified = out.unverified.max(current.file_count());
        }
        out.unverified = out.unverified.max(current.unverified_files);
        Ok(out)
    }
}
fn verified_entry(entry: &InventoryEntry) -> bool {
    entry
        .digests
        .iter()
        .any(|d| d.algorithm == DigestAlgorithm::Sha256 && d.bytes.len() == 32)
}
impl IncrementalSummary {
    fn change(&mut self, path: &str, kind: &str) {
        if self.changes.len() < 256
            && self
                .changes
                .iter()
                .map(|(p, k)| p.len() + k.len())
                .sum::<usize>()
                .saturating_add(path.len() + kind.len())
                <= PAGE_BYTE_BUDGET
        {
            self.changes.push((path.into(), kind.into()));
        } else {
            self.changes_truncated = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn inventory() -> ScanInventory {
        ScanInventory {
            version: 1,
            root: NativePath::Unix(b"/test".to_vec()),
            root_device: 1,
            root_file_id: 2,
            engine: "engine".into(),
            options_sha256: "options".into(),
            complete: true,
            files: BTreeMap::new(),
            cache_hits: 0,
            entry_count: 0,
            unverified_files: 0,
            coverage_reasons: Vec::new(),
            journal_id: None,
            nonce: None,
            seal_sha256: None,
            disk: None,
        }
    }
    fn entry(byte: u8) -> InventoryEntry {
        InventoryEntry {
            relative: NativePath::Unix(b"image.png".to_vec()),
            stamp: FileStamp {
                device: 1,
                file_id: 3,
                size_bytes: 1,
                modified_ns: Some(7),
                created_ns: None,
                changed_ns: None,
            },
            digests: vec![ContentDigest {
                algorithm: DigestAlgorithm::Sha256,
                bytes: vec![byte; 32],
            }],
        }
    }
    #[test]
    fn full_hash_detects_changes_with_equal_size_and_restored_mtime() {
        let mut old = inventory();
        old.files.insert("image.png".into(), entry(1));
        let mut current = old.clone();
        current.files.insert("image.png".into(), entry(2));
        assert_eq!(old.compare(&current, "baseline").unwrap().changed, 1);
        current.files.get_mut("image.png").unwrap().stamp.file_id = 4;
        assert_eq!(old.compare(&current, "baseline").unwrap().replaced, 1);
    }
    #[test]
    fn incomplete_or_incompatible_inventory_never_claims_removal() {
        let mut old = inventory();
        old.files.insert("image.png".into(), entry(1));
        let mut current = inventory();
        assert_eq!(old.compare(&current, "baseline").unwrap().removed, 1);
        current.complete = false;
        let d = old.compare(&current, "baseline").unwrap();
        assert_eq!(d.removed, 0);
        assert_eq!(d.unverified, 1);
        current.complete = true;
        current.engine = "new engine".into();
        assert!(
            !old.compare(&current, "baseline")
                .unwrap()
                .baseline_compatible
        );
        let mut partial = old.clone();
        partial.complete = false;
        let mut added = old.clone();
        added.files.insert("new.png".into(), entry(2));
        assert_eq!(partial.compare(&added, "baseline").unwrap().added, 0);
        current.root_file_id = 99;
        assert!(old.compare(&current, "baseline").is_err());
    }
    #[test]
    fn paged_disk_inventory_exceeds_old_limits_and_survives_reopen() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        std::fs::create_dir(&source).unwrap();
        let root = ScanRoot::open(&source, super::super::SymlinkPolicy::Skip).unwrap();
        let path = temp.path().join("inventory.sqlite");
        let mut old =
            ScanInventory::new_disk(&root, &ScanOptions::default(), "engine", &path).unwrap();
        for i in 0..10_021 {
            old.insert(&format!("{i:05}.png"), &entry(1)).unwrap();
        }
        old.seal().unwrap();
        let receipt = serde_json::to_vec(&old).unwrap();
        assert!(receipt.len() < 4096);
        assert!(old.files.is_empty());
        drop(old);
        let mut old: ScanInventory = serde_json::from_slice(&receipt).unwrap();
        old.attach_disk(&path).unwrap();
        let mut current =
            ScanInventory::new_disk(&root, &ScanOptions::default(), "engine", &path).unwrap();
        for i in 0..10_020 {
            current
                .insert(&format!("{i:05}.png"), &entry(if i == 42 { 2 } else { 1 }))
                .unwrap();
        }
        current.insert("new.png", &entry(3)).unwrap();
        let delta = old.compare(&current, "baseline").unwrap();
        assert_eq!(
            (delta.added, delta.changed, delta.removed, delta.unchanged),
            (1, 1, 1, 10_019)
        );
        assert!(delta.comparison_complete);
        let mut unavailable: ScanInventory = serde_json::from_slice(&receipt).unwrap();
        unavailable
            .attach_disk(temp.path().join("missing"))
            .unwrap();
        let delta = unavailable.compare(&current, "baseline").unwrap();
        assert_eq!(delta.removed, 0);
        assert!(!delta.comparison_complete);
        assert!(delta.unverified >= 10_021);
    }
    #[test]
    fn recreated_sidecar_cannot_alias_an_old_empty_inventory() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        std::fs::create_dir(&source).unwrap();
        let root = ScanRoot::open(&source, super::super::SymlinkPolicy::Skip).unwrap();
        let path = temp.path().join("inventory.sqlite");
        let mut old =
            ScanInventory::new_disk(&root, &ScanOptions::default(), "engine", &path).unwrap();
        old.seal().unwrap();
        let receipt = serde_json::to_vec(&old).unwrap();
        drop(old);
        std::fs::remove_file(&path).unwrap();
        let mut current =
            ScanInventory::new_disk(&root, &ScanOptions::default(), "engine", &path).unwrap();
        let mut old: ScanInventory = serde_json::from_slice(&receipt).unwrap();
        old.attach_disk(&path).unwrap();
        assert!(!old.complete);
        assert!(old.disk.is_none());
        current.insert("new.png", &entry(3)).unwrap();
        let result = old.compare(&current, "baseline").unwrap();
        assert_eq!(result.added, 0);
        assert_eq!(result.removed, 0);
        assert_eq!(result.unverified, 1);
    }
    #[test]
    fn receipt_seal_detects_row_and_checksum_tampering() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        std::fs::create_dir(&source).unwrap();
        let root = ScanRoot::open(&source, super::super::SymlinkPolicy::Skip).unwrap();
        let path = temp.path().join("inventory.sqlite");
        let mut old =
            ScanInventory::new_disk(&root, &ScanOptions::default(), "engine", &path).unwrap();
        old.insert("image.png", &entry(1)).unwrap();
        old.seal().unwrap();
        let receipt = serde_json::to_vec(&old).unwrap();
        drop(old);
        let conn = open_disk(&path).unwrap();
        let changed = codec::encode(&entry(99), ENTRY_BUDGET).unwrap();
        conn.execute(
            "UPDATE inventory_entries SET data=?1,sha256=?2",
            params![changed, Sha256::digest(&changed).as_slice()],
        )
        .unwrap();
        drop(conn);
        let mut old: ScanInventory = serde_json::from_slice(&receipt).unwrap();
        old.attach_disk(&path).unwrap();
        assert!(!old.complete);
        assert!(old.disk.is_none());
        assert!(
            old.coverage_reasons
                .iter()
                .any(|r| r.contains("seal mismatch"))
        );
    }
    #[test]
    fn failed_hash_path_is_unverified_once_and_never_removed() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("image.png"), b"content").unwrap();
        let root = ScanRoot::open(temp.path(), super::super::SymlinkPolicy::Skip).unwrap();
        let mut old = ScanInventory::new(&root, &ScanOptions::default(), "engine").unwrap();
        let mut current = ScanInventory::new(&root, &ScanOptions::default(), "engine").unwrap();
        let opened = root
            .open_file(
                &NativePath::from_path(Path::new("image.png")),
                super::super::SymlinkPolicy::Skip,
            )
            .unwrap();
        let mut e = entry(1);
        e.relative = opened.relative.clone();
        e.stamp = opened.stamp.clone();
        old.insert("image.png", &e).unwrap();
        current
            .record(&ScannedFile {
                task: super::super::FileTask {
                    id: 1,
                    relative: opened.relative,
                    evidence_path: opened.evidence_path,
                    stamp: opened.stamp,
                },
                hashes: None,
                records: Vec::new(),
                error: Some("permission/mutation prevented full hashing".into()),
                unstable: false,
                cache_hit: false,
            })
            .unwrap();
        let delta = old.compare(&current, "baseline").unwrap();
        assert_eq!(delta.unverified, 1);
        assert_eq!(delta.removed, 0);
        assert_eq!(delta.changed, 0);
        assert!(!delta.comparison_complete);
    }
}
