//! Independent, revision-bound jobs. Inputs and results are paged; no case schema
//! or legacy slice API changes. A stopped job never represents complete coverage.
use crate::{AnalysisLimits, check_record, encoded_size, hex, invalid, schema::*};
use metaxtract_storage::{AccessMode, AuditAnchor, CaseWorkspace, SearchQuery};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    io,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Instant,
};

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct JobLimits {
    pub max_records: u64,
    pub max_input_bytes: u64,
    pub max_working_bytes: usize,
    pub max_disk_bytes: u64,
    pub max_results: u64,
    pub max_result_bytes: u64,
    pub max_comparisons: u64,
    pub max_wall_time_ms: u64,
    pub max_page_bytes: usize,
}
impl Default for JobLimits {
    fn default() -> Self {
        Self {
            max_records: 5_000_000,
            max_input_bytes: 100 * 1024 * 1024 * 1024,
            max_working_bytes: 64 * 1024 * 1024,
            max_disk_bytes: 4 * 1024 * 1024 * 1024,
            max_results: 5_000_000,
            max_result_bytes: 2 * 1024 * 1024 * 1024,
            max_comparisons: 5_000_000,
            max_wall_time_ms: 300_000,
            max_page_bytes: 1024 * 1024,
        }
    }
}
impl JobLimits {
    fn validate(self) -> io::Result<()> {
        if self.max_working_bytes < 256 * 1024
            || self.max_disk_bytes < 64 * 1024
            || self.max_disk_bytes > i64::MAX as u64
            || self.max_wall_time_ms == 0
            || self.max_page_bytes == 0
        {
            return Err(invalid("invalid independent analysis budgets"));
        }
        Ok(())
    }
    pub fn record_limits(self) -> AnalysisLimits {
        AnalysisLimits {
            max_bytes: self.max_working_bytes / 32,
            ..Default::default()
        }
    }
}

#[derive(Clone)]
pub struct JobControl {
    started: Arc<Instant>,
    cancelled: Arc<AtomicBool>,
    total: Arc<AtomicU64>,
    total_known: Arc<AtomicBool>,
    processed: Arc<AtomicU64>,
    results: Arc<AtomicU64>,
    evidence_bytes: Arc<AtomicU64>,
    deadline_ms: Arc<AtomicU64>,
}
impl Default for JobControl {
    fn default() -> Self {
        Self {
            started: Arc::new(Instant::now()),
            cancelled: Default::default(),
            total: Default::default(),
            total_known: Default::default(),
            processed: Default::default(),
            results: Default::default(),
            evidence_bytes: Default::default(),
            deadline_ms: Arc::new(AtomicU64::new(u64::MAX)),
        }
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct JobProgress {
    pub evidence_input_bytes: u64,
    pub total_records: u64,
    pub total_records_known: bool,
    pub processed_records: u64,
    pub results: u64,
    pub cancelled: bool,
}
impl JobControl {
    /// Count actual caller-opened evidence reads, including reads before failure.
    pub fn record_evidence_read(&self, bytes: u64) -> io::Result<()> {
        self.evidence_bytes
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                n.checked_add(bytes)
            })
            .map_err(|_| limited("analysis evidence read counter overflow"))?;
        Ok(())
    }
    pub fn checkpoint_with_limits(&self, limits: JobLimits) -> io::Result<()> {
        self.checkpoint()?;
        if self.started.elapsed().as_millis()
            >= u128::from(
                limits
                    .max_wall_time_ms
                    .min(self.deadline_ms.load(Ordering::Relaxed)),
            )
        {
            return Err(limited("analysis deadline reached"));
        }
        Ok(())
    }
    pub fn new() -> Self {
        Self::default()
    }
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }
    pub fn progress(&self) -> JobProgress {
        JobProgress {
            evidence_input_bytes: self.evidence_bytes.load(Ordering::Relaxed),
            total_records: self.total.load(Ordering::Relaxed),
            total_records_known: self.total_known.load(Ordering::Relaxed),
            processed_records: self.processed.load(Ordering::Relaxed),
            results: self.results.load(Ordering::Relaxed),
            cancelled: self.cancelled.load(Ordering::Relaxed),
        }
    }
    pub(crate) fn checkpoint(&self) -> io::Result<()> {
        if self.cancelled.load(Ordering::Relaxed) {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "analysis cancelled",
            ))
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobScope {
    pub case_id: String,
    pub revision: u64,
    pub anchor: AuditAnchor,
    pub scan_id: String,
    pub query: Option<SearchQuery>,
    pub operation: String,
    pub options: Value,
    pub request_sha256: String,
}
impl JobScope {
    pub fn matches(
        &self,
        query: &SearchQuery,
        operation: &str,
        options: &Value,
    ) -> io::Result<bool> {
        Ok(self.operation == operation
            && &self.options == options
            && serde_json::to_value(&self.query).map_err(io::Error::other)?
                == serde_json::to_value(query).map_err(io::Error::other)?)
    }
    pub fn check_case(&self, case: &CaseWorkspace) -> io::Result<()> {
        let (case_id, revision) = case.identity_revision()?;
        if case_id != self.case_id || revision != self.revision || case.audit_head()? != self.anchor
        {
            return Err(invalid(
                "analysis scope is stale: case identity, revision or audit anchor changed",
            ));
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum JobStatus {
    NotRun,
    Running,
    Complete,
    LimitReached,
    Cancelled,
    Failed,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobSummary {
    pub format: String,
    pub scope: JobScope,
    pub status: JobStatus,
    pub reason: Option<String>,
    pub total_records: u64,
    pub total_records_known: bool,
    pub processed_records: u64,
    pub partial_record_id: Option<i64>,
    pub results: u64,
    pub result_bytes: u64,
    pub input_bytes: u64,
    pub evidence_input_bytes: u64,
    pub comparisons: u64,
    pub disk_bytes: u64,
    pub elapsed_ms: u64,
    pub limits: JobLimits,
    pub counts: std::collections::BTreeMap<String, u64>,
    pub case_integrity_verified: bool,
    pub integrity_input_bytes: Option<u64>,
    pub peak_disk_bytes: Option<u64>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResultPage {
    pub summary: JobSummary,
    pub section: String,
    pub offset: u64,
    pub next_offset: Option<u64>,
    pub total: u64,
    pub items: Vec<Value>,
    pub record_ids: Vec<Option<i64>>,
}
#[derive(Default)]
pub(crate) struct SortKey {
    pub n0: i64,
    pub n1: i64,
    pub n2: i64,
    pub a: String,
    pub b: String,
    pub c: String,
}
#[derive(Debug)]
struct Budget(&'static str);
impl std::fmt::Display for Budget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Budget {}
pub fn limited(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, Budget(reason))
}
pub fn is_resource_limit(error: &io::Error) -> bool {
    is_limit(error, 0)
}

fn is_limit(error: &(dyn std::error::Error + 'static), depth: u8) -> bool {
    if depth > 12 {
        return false;
    }
    if error.is::<Budget>() {
        return true;
    }
    if let Some(error) = error.downcast_ref::<io::Error>() {
        if matches!(
            error.kind(),
            io::ErrorKind::OutOfMemory | io::ErrorKind::FileTooLarge | io::ErrorKind::StorageFull
        ) {
            return true;
        }
        if error.get_ref().is_some_and(|e| is_limit(e, depth + 1)) {
            return true;
        }
    }
    if error
        .downcast_ref::<rusqlite::Error>()
        .is_some_and(|e| e.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull))
    {
        return true;
    }
    error.source().is_some_and(|e| is_limit(e, depth + 1))
}

pub(crate) fn sql(error: rusqlite::Error) -> io::Error {
    if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) {
        limited("analysis temporary disk limit or filesystem capacity reached")
    } else {
        io::Error::other(error)
    }
}
pub(crate) fn encode(value: &impl Serialize) -> io::Result<String> {
    serde_json::to_string(value).map_err(io::Error::other)
}
pub(crate) fn decode<T: serde::de::DeserializeOwned>(value: &str) -> io::Result<T> {
    serde_json::from_str(value).map_err(io::Error::other)
}
pub struct ScopedJob {
    pub(crate) conn: Connection,
    _file: tempfile::NamedTempFile,
    pub(crate) source_reader: CaseWorkspace,
    source_version: u64,
    source_file: (
        u64,
        Option<std::time::SystemTime>,
        Option<std::time::SystemTime>,
    ),
    pub(crate) summary: JobSummary,
}
pub(crate) struct Builder {
    pub job: ScopedJob,
    pub control: JobControl,
    pub started: Instant,
}
impl ScopedJob {
    fn file_stamp(
        path: &Path,
    ) -> io::Result<(
        u64,
        Option<std::time::SystemTime>,
        Option<std::time::SystemTime>,
    )> {
        let metadata = std::fs::metadata(path)?;
        Ok((
            metadata.len(),
            metadata.modified().ok(),
            metadata.created().ok(),
        ))
    }
    pub(crate) fn source_current(&self) -> io::Result<()> {
        self.summary.scope.check_case(&self.source_reader)?;
        if self.source_reader.data_version()? != self.source_version
            || Self::file_stamp(self.source_reader.path())? != self.source_file
        {
            return Err(invalid(
                "case database changed outside the analysis snapshot",
            ));
        }
        Ok(())
    }
    /// Shared lifecycle for individual analysis algorithms. A budget/cancellation
    /// produces a labelled prefix, while invalid evidence makes all pages unavailable.
    pub(crate) fn build(
        case: &CaseWorkspace,
        query: &SearchQuery,
        operation: &str,
        options: Value,
        limits: JobLimits,
        control: JobControl,
        body: impl FnOnce(&mut Builder) -> io::Result<()>,
    ) -> io::Result<Self> {
        let started = *control.started;
        limits.validate()?;
        control
            .deadline_ms
            .fetch_min(limits.max_wall_time_ms, Ordering::Relaxed);
        query.validate()?;
        if operation.is_empty() || operation.len() > 64 {
            return Err(invalid("invalid analysis operation"));
        }
        encoded_size(&options, limits.max_working_bytes / 32)?;
        encoded_size(query, limits.max_working_bytes / 32)?;
        let source_reader = CaseWorkspace::open(case.path(), AccessMode::ReadOnly)?;
        source_reader.set_read_cache_budget(limits.max_working_bytes / 4)?;
        let source_version = source_reader.data_version()?;
        let source_file = Self::file_stamp(case.path())?;
        let (case_id, revision) = case.identity_revision()?;
        let anchor = case.audit_head()?;
        let request_sha256 = hex(&Sha256::digest(
            serde_json::to_vec(&(&case_id, revision, &anchor, query, operation, &options))
                .map_err(io::Error::other)?,
        ));
        let scope = JobScope {
            case_id,
            revision,
            anchor,
            scan_id: query.records.scan_id.clone(),
            query: Some(query.clone()),
            operation: operation.into(),
            options,
            request_sha256,
        };
        scope.check_case(case)?;
        control.total.store(0, Ordering::Relaxed);
        control.total_known.store(false, Ordering::Relaxed);
        control.processed.store(0, Ordering::Relaxed);
        control.results.store(0, Ordering::Relaxed);
        let file = tempfile::NamedTempFile::new()?;
        let mut conn = Connection::open(file.path()).map_err(sql)?;
        // Keep rollback data on disk. Reserving two thirds also accommodates the
        // rollback journal and bounded sort work instead of a dataset-sized RAM journal.
        conn.execute_batch(&format!("PRAGMA page_size=4096; PRAGMA max_page_count={}; PRAGMA cache_size=-{}; PRAGMA journal_mode=DELETE; PRAGMA synchronous=OFF; PRAGMA temp_store=FILE;
            CREATE TABLE items(id INTEGER PRIMARY KEY,section TEXT NOT NULL,n0 INTEGER,n1 INTEGER,n2 INTEGER,a TEXT,b TEXT,c TEXT,payload TEXT NOT NULL,record_id INTEGER);
            CREATE INDEX item_order ON items(section,n0,n1,n2,a,b,c,id); CREATE INDEX item_group ON items(section,a,n0,n1,n2,b,c,id);", (limits.max_disk_bytes / 3 / 4096).max(4), (limits.max_working_bytes / 4096).max(16))).map_err(sql)?;
        let _ = conn.set_limit(
            rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH,
            (limits.max_working_bytes / 32).min(i32::MAX as usize) as i32,
        );
        let stop = control.clone();
        conn.progress_handler(
            1000,
            Some(move || {
                stop.progress().cancelled
                    || started.elapsed().as_millis() >= u128::from(limits.max_wall_time_ms)
            }),
        )
        .map_err(sql)?;
        let source_stop = control.clone();
        source_reader.set_read_checkpoint(Some(move || {
            source_stop.progress().cancelled
                || started.elapsed().as_millis() >= u128::from(limits.max_wall_time_ms)
        }))?;
        let summary = JobSummary {
            format: "metaxtract.scoped-analysis.v1".into(),
            scope,
            status: JobStatus::Running,
            reason: None,
            total_records: 0,
            total_records_known: false,
            processed_records: 0,
            partial_record_id: None,
            results: 0,
            result_bytes: 0,
            input_bytes: 0,
            evidence_input_bytes: 0,
            comparisons: 0,
            disk_bytes: 0,
            elapsed_ms: 0,
            limits,
            counts: Default::default(),
            case_integrity_verified: false,
            integrity_input_bytes: Some(0),
            peak_disk_bytes: None,
        };
        let mut builder = Builder {
            job: Self {
                conn,
                _file: file,
                source_reader,
                source_version,
                source_file,
                summary,
            },
            control,
            started,
        };
        let result = builder
            .checkpoint()
            .and_then(|_| {
                if builder
                    .job
                    .source_reader
                    .scan_info(&builder.job.summary.scope.scan_id)?
                    .is_none()
                {
                    return Err(invalid("analysis scan does not exist"));
                }
                let query = builder
                    .job
                    .summary
                    .scope
                    .query
                    .as_ref()
                    .ok_or_else(|| invalid("missing internal query scope"))?;
                let total = builder.job.source_reader.count_search(query)?;
                builder.job.summary.total_records = total;
                builder.job.summary.total_records_known = true;
                builder.control.total.store(total, Ordering::Relaxed);
                builder.control.total_known.store(true, Ordering::Relaxed);
                body(&mut builder)
            })
            .and_then(|_| {
                if builder.job.summary.processed_records != builder.job.summary.total_records {
                    return Err(invalid("analysis did not cover its fixed query"));
                }
                builder.checkpoint()?;
                let started = builder.started;
                let control = builder.control.clone();
                let limits = builder.job.summary.limits;
                let disk = builder.disk_bytes()?;
                builder.job.summary.integrity_input_bytes = None;
                let (_, usage) = builder.job.source_reader.verify_integrity_controlled(
                    Some(&builder.job.summary.scope.anchor),
                    metaxtract_storage::IntegrityLimits {
                        max_working_bytes: limits.max_working_bytes,
                        max_temporary_bytes: limits.max_disk_bytes.saturating_sub(disk),
                        max_payload_read_bytes: limits
                            .max_input_bytes
                            .saturating_sub(builder.job.summary.input_bytes)
                            .saturating_sub(builder.control.evidence_bytes.load(Ordering::Relaxed)),
                    },
                    move || {
                        control.checkpoint()?;
                        if started.elapsed().as_millis() >= u128::from(limits.max_wall_time_ms) {
                            return Err(limited(
                                "analysis deadline reached during case verification",
                            ));
                        }
                        Ok(())
                    },
                )?;
                builder.job.summary.case_integrity_verified = true;
                builder.job.summary.integrity_input_bytes = Some(usage.payload_read_bytes);
                builder.job.summary.input_bytes += usage.payload_read_bytes;
                builder.job.summary.peak_disk_bytes = Some(disk + usage.temporary_bytes);
                builder.job.summary.scope.check_case(case)?;
                builder.checkpoint()
            });
        // Browsing a stopped prefix must not inherit a cancelled SQL callback.
        builder
            .job
            .conn
            .progress_handler(0, None::<fn() -> bool>)
            .map_err(sql)?;
        builder
            .job
            .source_reader
            .set_read_checkpoint(None::<fn() -> bool>)?;
        let result = result.map_err(|error| {
            if error
                .get_ref()
                .and_then(|e| e.downcast_ref::<rusqlite::Error>())
                .is_some_and(|e| {
                    e.sqlite_error_code() == Some(rusqlite::ErrorCode::OperationInterrupted)
                })
            {
                builder.checkpoint().err().unwrap_or(error)
            } else {
                error
            }
        });
        let result = match builder.job.source_current() {
            Ok(()) => result,
            Err(e) => Err(e),
        };
        builder.job.summary.status = match result {
            Ok(()) if builder.job.summary.status == JobStatus::NotRun => JobStatus::NotRun,
            Ok(()) => JobStatus::Complete,
            Err(error) => {
                let state = if error.kind() == io::ErrorKind::Interrupted {
                    JobStatus::Cancelled
                } else if is_limit(&error, 0) {
                    JobStatus::LimitReached
                } else {
                    JobStatus::Failed
                };
                builder.job.summary.reason = Some(error.to_string());
                state
            }
        };
        builder.job.summary.disk_bytes = builder.disk_bytes()?;
        builder.job.summary.evidence_input_bytes =
            builder.control.evidence_bytes.load(Ordering::Relaxed);
        builder.job.summary.input_bytes = builder
            .job
            .summary
            .input_bytes
            .saturating_add(builder.job.summary.evidence_input_bytes);
        builder.job.summary.elapsed_ms =
            started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        Ok(builder.job)
    }
    pub fn summary(&self) -> &JobSummary {
        &self.summary
    }
    pub fn public_summary(&self) -> JobSummary {
        let mut result = self.summary.clone();
        if let Some(profile) = result
            .scope
            .options
            .get("redaction")
            .filter(|v| !v.is_null())
        {
            let name = profile.get("name").cloned().unwrap_or(Value::Null);
            result.scope.query = None;
            result.scope.options =
                serde_json::json!({"parameters_withheld":true,"redaction_profile":name});
        }
        result
    }
    pub fn current(&self) -> io::Result<()> {
        if self.summary.status == JobStatus::Failed
            || self.summary.status == JobStatus::Running
            || self.summary.status == JobStatus::NotRun
        {
            return Err(invalid(
                "failed or unfinished analysis cannot publish result pages",
            ));
        }
        self.source_current()
    }
    pub fn temporary_path(&self) -> &Path {
        self._file.path()
    }
    pub fn compact_cache(&self) -> io::Result<()> {
        self.conn
            .execute_batch("PRAGMA cache_size=-256; PRAGMA shrink_memory;")
            .map_err(sql)?;
        self.source_reader.set_read_cache_budget(256 * 1024)
    }
    pub fn page(&self, section: &str, offset: u64, limit: usize) -> io::Result<ResultPage> {
        self.page_group(section, None, offset, limit)
    }
    pub fn page_group(
        &self,
        section: &str,
        group: Option<&str>,
        offset: u64,
        limit: usize,
    ) -> io::Result<ResultPage> {
        self.current()?;
        if limit == 0 || limit > 256 || offset > i64::MAX as u64 {
            return Err(invalid("invalid analysis result page"));
        }
        let mut bindings = vec![rusqlite::types::Value::Text(section.into())];
        let condition = if let Some(group) = group {
            bindings.push(rusqlite::types::Value::Text(group.into()));
            "section=?1 AND a=?2"
        } else {
            "section=?1"
        };
        let total: u64 = self
            .conn
            .query_row(
                &format!("SELECT count(*) FROM items WHERE {condition}"),
                rusqlite::params_from_iter(&bindings),
                |r| r.get(0),
            )
            .map_err(sql)?;
        let mut statement = self.conn.prepare(&format!("SELECT payload,record_id FROM items WHERE {condition} ORDER BY n0,n1,n2,a,b,c,id LIMIT {limit} OFFSET {offset}")).map_err(sql)?;
        let mut rows = statement
            .query(rusqlite::params_from_iter(&bindings))
            .map_err(sql)?;
        let mut items = vec![];
        let mut record_ids = vec![];
        let mut bytes = 0;
        let max = self
            .summary
            .limits
            .max_page_bytes
            .min(self.summary.limits.max_working_bytes / 16);
        while let Some(row) = rows.next().map_err(sql)? {
            let data: String = row.get(0).map_err(sql)?;
            if bytes + data.len() > max && !items.is_empty() {
                break;
            }
            if data.len() > max {
                return Err(limited(
                    "one analysis result exceeds the display page budget",
                ));
            }
            bytes += data.len();
            items.push(decode(&data)?);
            record_ids.push(row.get(1).map_err(sql)?);
        }
        let next = offset.saturating_add(items.len() as u64);
        self.current()?;
        Ok(ResultPage {
            summary: self.public_summary(),
            section: section.into(),
            offset,
            next_offset: (next < total).then_some(next),
            total,
            items,
            record_ids,
        })
    }
}
impl Builder {
    pub fn remaining_input_bytes(&self) -> u64 {
        self.job
            .summary
            .limits
            .max_input_bytes
            .saturating_sub(self.job.summary.input_bytes)
            .saturating_sub(self.control.evidence_bytes.load(Ordering::Relaxed))
    }
    pub fn not_run(&mut self, reason: &str) {
        self.job.summary.status = JobStatus::NotRun;
        self.job.summary.reason = Some(reason.into());
    }
    pub fn compare(&mut self, amount: u64) -> io::Result<()> {
        self.checkpoint()?;
        if amount
            > self
                .job
                .summary
                .limits
                .max_comparisons
                .saturating_sub(self.job.summary.comparisons)
        {
            return Err(limited("analysis comparison budget reached"));
        }
        self.job.summary.comparisons += amount;
        Ok(())
    }
    pub fn checkpoint(&self) -> io::Result<()> {
        self.control.checkpoint()?;
        if self.started.elapsed().as_millis()
            >= u128::from(self.job.summary.limits.max_wall_time_ms)
        {
            return Err(limited("analysis deadline reached"));
        }
        Ok(())
    }
    pub fn disk_bytes(&self) -> io::Result<u64> {
        let pages: u64 = self
            .job
            .conn
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .map_err(sql)?;
        Ok(pages * 4096)
    }
    pub fn count(&mut self, key: &str, amount: u64) {
        let entry = self.job.summary.counts.entry(key.into()).or_default();
        *entry = entry.saturating_add(amount);
    }
    pub fn emit(&mut self, section: &str, sort: SortKey, value: &impl Serialize) -> io::Result<()> {
        self.emit_from(section, sort, value, self.job.summary.partial_record_id)
    }
    pub fn emit_from(
        &mut self,
        section: &str,
        sort: SortKey,
        value: &impl Serialize,
        record_id: Option<i64>,
    ) -> io::Result<()> {
        self.checkpoint()?;
        let limits = self.job.summary.limits;
        if self.job.summary.results >= limits.max_results {
            return Err(limited("analysis result count limit reached"));
        }
        let size = encoded_size(value, limits.max_working_bytes / 32)? as u64;
        if size > limits.max_page_bytes.min(limits.max_working_bytes / 16) as u64 {
            return Err(limited("one result exceeds its configured page budget"));
        }
        if size
            > limits
                .max_result_bytes
                .saturating_sub(self.job.summary.result_bytes)
        {
            return Err(limited("analysis output byte budget reached"));
        }
        self.job
            .conn
            .execute(
                "INSERT INTO items(section,n0,n1,n2,a,b,c,payload,record_id)VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    section,
                    sort.n0,
                    sort.n1,
                    sort.n2,
                    sort.a,
                    sort.b,
                    sort.c,
                    encode(value)?, record_id
                ],
            )
            .map_err(sql)?;
        self.job.summary.results += 1;
        self.job.summary.result_bytes += size;
        self.control
            .results
            .store(self.job.summary.results, Ordering::Relaxed);
        Ok(())
    }
    pub fn records(
        &mut self,
        case: &CaseWorkspace,
        consume: impl FnMut(&mut Self, i64, u64, ExtractionRecord) -> io::Result<()>,
    ) -> io::Result<()> {
        let query = self
            .job
            .summary
            .scope
            .query
            .clone()
            .ok_or_else(|| invalid("missing internal query scope"))?;
        self.records_query(case, &query, consume)
    }
    pub fn include_query(&mut self, query: &SearchQuery) -> io::Result<()> {
        self.job.summary.total_records_known = false;
        self.control.total_known.store(false, Ordering::Relaxed);
        query.validate()?;
        encoded_size(query, self.job.summary.limits.record_limits().max_bytes)?;
        self.checkpoint()?;
        if self
            .job
            .source_reader
            .scan_info(&query.records.scan_id)?
            .is_none()
        {
            return Err(invalid("comparison baseline scan does not exist"));
        }
        let count = self.job.source_reader.count_search(query)?;
        self.job.summary.total_records = self
            .job
            .summary
            .total_records
            .checked_add(count)
            .ok_or_else(|| limited("analysis input count overflow"))?;
        self.control
            .total
            .store(self.job.summary.total_records, Ordering::Relaxed);
        self.job.summary.total_records_known = true;
        self.control.total_known.store(true, Ordering::Relaxed);
        Ok(())
    }
    pub fn records_query(
        &mut self,
        case: &CaseWorkspace,
        query: &SearchQuery,
        mut consume: impl FnMut(&mut Self, i64, u64, ExtractionRecord) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut cursor = None;
        loop {
            self.checkpoint()?;
            self.job.summary.scope.check_case(case)?;
            self.job.source_current()?;
            // A header page is small; record blobs are bounded before allocation.
            let page = self
                .job
                .source_reader
                .search_records(query, cursor.as_ref(), 64)?;
            for header in page.items {
                self.checkpoint()?;
                let limits = self.job.summary.limits;
                if self.job.summary.processed_records >= limits.max_records {
                    return Err(limited("analysis input record limit reached"));
                }
                self.job.summary.partial_record_id = Some(header.id);
                let (record, read_bytes) = self
                    .job
                    .source_reader
                    .record_bounded_with_size(
                        header.id,
                        limits
                            .record_limits()
                            .max_bytes
                            .min(self.remaining_input_bytes().min(usize::MAX as u64) as usize),
                    )?
                    .ok_or_else(|| invalid("analysis source record disappeared"))?;
                self.job.summary.input_bytes += read_bytes as u64;
                check_record(&record, limits.record_limits())?;
                encoded_size(&record, limits.record_limits().max_bytes)?;
                let ordinal = self.job.summary.processed_records;
                consume(self, header.id, ordinal, record)?;
                self.job.summary.partial_record_id = None;
                self.job.summary.processed_records += 1;
                self.control
                    .processed
                    .store(self.job.summary.processed_records, Ordering::Relaxed);
            }
            if page.next.is_none() {
                break;
            }
            cursor = page.next;
        }
        Ok(())
    }
}

/// A timeline can run without starting duplicate, geographic or report work.
pub fn run_timeline(
    case: &CaseWorkspace,
    query: &SearchQuery,
    limits: JobLimits,
    control: JobControl,
) -> io::Result<ScopedJob> {
    crate::scoped::run(
        case,
        query,
        crate::scoped::AnalysisKind::Timeline,
        &Default::default(),
        limits,
        control,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use metaxtract_storage::{ScanStatus, SearchExpression};
    fn case() -> (tempfile::TempDir, CaseWorkspace, SearchQuery) {
        let directory = tempfile::tempdir().unwrap();
        let case =
            CaseWorkspace::create(directory.path().join("case.mxcase"), "Scoped jobs").unwrap();
        let scan = case.begin_scan("fixtures", "tests").unwrap();
        for name in ["a", "b", "c"] {
            case.append_record(
                &scan,
                &ExtractionRecord::new(SourceDescriptor {
                    path: EvidencePath::root(RelativePath::parse(name).unwrap()),
                    kind: SourceKind::File,
                    identity: FileIdentity {
                        size_bytes: 1,
                        created_ns: None,
                        modified_ns: Some(1_700_000_000_123_456_789),
                        stable_id: None,
                    },
                    declared_media_type: None,
                    detected_media_type: None,
                }),
            )
            .unwrap();
        }
        case.finish_scan(&scan, ScanStatus::Completed).unwrap();
        (
            directory,
            case,
            SearchQuery::new(scan, SearchExpression::All(vec![])),
        )
    }
    #[test]
    fn fixed_scope_pages_limits_cancellation_and_cleanup() {
        let (_root, case, query) = case();
        let run = |limits, control| {
            ScopedJob::build(
                &case,
                &query,
                "fixture",
                Value::Null,
                limits,
                control,
                |b| {
                    b.records(&case, |b, _, n, record| {
                        b.emit(
                            "records",
                            SortKey {
                                n1: n as i64,
                                ..Default::default()
                            },
                            &record.source.path,
                        )
                    })
                },
            )
            .unwrap()
        };
        let job = run(JobLimits::default(), JobControl::new());
        assert_eq!(job.summary.status, JobStatus::Complete);
        assert_eq!(job.summary.processed_records, 3);
        assert_eq!(job.page("records", 2, 1).unwrap().items.len(), 1);
        assert!(
            job.summary
                .scope
                .matches(&query, "fixture", &Value::Null)
                .unwrap()
        );
        assert!(
            !job.summary
                .scope
                .matches(&query, "other", &Value::Null)
                .unwrap()
        );
        let limited = run(
            JobLimits {
                max_results: 1,
                ..Default::default()
            },
            JobControl::new(),
        );
        assert_eq!(limited.summary.status, JobStatus::LimitReached);
        assert_eq!(limited.page("records", 0, 16).unwrap().total, 1);
        assert_eq!(job.page("records", 0, 16).unwrap().total, 3);
        let stop = JobControl::new();
        stop.cancel();
        assert_eq!(
            run(JobLimits::default(), stop).summary.status,
            JobStatus::Cancelled
        );
        let temp = job.temporary_path().to_owned();
        case.set_title("Changed").unwrap();
        assert!(job.page("records", 0, 1).is_err());
        drop(job);
        assert!(!temp.exists());
    }
    #[test]
    fn evidence_and_revision_failure_cannot_publish() {
        let (_root, case, query) = case();
        let job = ScopedJob::build(
            &case,
            &query,
            "fixture",
            Value::Null,
            JobLimits::default(),
            JobControl::new(),
            |b| {
                b.records(&case, |_, _, _, _| Ok(()))?;
                case.set_title("Concurrent edit")
            },
        )
        .unwrap();
        assert_eq!(job.summary.status, JobStatus::Failed);
        assert!(job.page("records", 0, 1).is_err());
    }
    #[test]
    fn database_tampering_without_revision_changes_invalidates_completed_pages() {
        let (_root, case, query) = case();
        let job = run_timeline(&case, &query, JobLimits::default(), JobControl::new()).unwrap();
        assert_eq!(job.summary.status, JobStatus::Complete);
        let revision = case.info().unwrap().revision;
        let db = Connection::open(case.path()).unwrap();
        // A hostile external editor can remove audit triggers. Such corruption
        // must invalidate an already completed job even without a new revision.
        let triggers = db
            .prepare("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='records'")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        for name in triggers {
            db.execute_batch(&format!("DROP TRIGGER \"{}\"", name.replace('"', "\"\"")))
                .unwrap();
        }
        db.execute(
            "UPDATE records SET data=x'00' WHERE id=(SELECT min(id) FROM records)",
            [],
        )
        .unwrap();
        assert_eq!(revision, case.info().unwrap().revision);
        assert!(job.page("timeline", 0, 16).is_err());
    }
    #[test]
    fn scoped_timeline_matches_legacy_order_precision_and_evidence() {
        let (_root, case, query) = case();
        let records: Vec<_> = case
            .search_records(&query, None, 16)
            .unwrap()
            .items
            .iter()
            .map(|h| case.record(h.id).unwrap().unwrap())
            .collect();
        let expected = crate::provenance::timeline(&records, AnalysisLimits::default()).unwrap();
        assert_eq!(expected.len(), 3);
        let job = run_timeline(&case, &query, JobLimits::default(), JobControl::new()).unwrap();
        assert_eq!(job.summary.status, JobStatus::Complete);
        assert_eq!(
            job.page("timeline", 0, 16).unwrap().items,
            expected
                .iter()
                .map(|e| serde_json::to_value(e).unwrap())
                .collect::<Vec<_>>()
        );
    }
    #[test]
    fn active_sql_cancellation_is_distinct_from_invalid_evidence() {
        let (_root, case, query) = case();
        let control = JobControl::new();
        let started = Arc::new(AtomicBool::new(false));
        let entered = started.clone();
        let cancel = control.clone();
        let thread = std::thread::spawn(move || {
            while !entered.load(Ordering::Relaxed) {
                std::thread::yield_now();
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
            cancel.cancel();
        });
        let job = ScopedJob::build(&case, &query, "active-sql", Value::Null, JobLimits::default(), control, |b| {
            b.records(&case, |_,_,_,_| Ok(()))?;
            started.store(true, Ordering::Relaxed);
            b.job.conn.query_row("WITH RECURSIVE t(x) AS(VALUES(1) UNION ALL SELECT x+1 FROM t WHERE x<1000000000)SELECT sum(x) FROM t", [], |r| r.get::<_,i64>(0)).map_err(sql)?;
            Ok(())
        }).unwrap();
        thread.join().unwrap();
        assert_eq!(job.summary.status, JobStatus::Cancelled);
        let control = JobControl::new();
        let stop = control.clone();
        let job = ScopedJob::build(
            &case,
            &query,
            "invalid",
            Value::Null,
            JobLimits::default(),
            control,
            |b| {
                b.records(&case, |_, _, _, _| Ok(()))?;
                stop.cancel();
                Err(invalid("invalid evidence references"))
            },
        )
        .unwrap();
        assert_eq!(job.summary.status, JobStatus::Failed);
        assert!(job.page("timeline", 0, 1).is_err());
    }
    #[test]
    fn active_sql_uses_the_original_deadline_after_prior_work() {
        let (_root, case, query) = case();
        let start = Instant::now();
        let entered = Arc::new(AtomicBool::new(false));
        let marker = entered.clone();
        let job = ScopedJob::build(&case, &query, "deadline", Value::Null,
            JobLimits { max_wall_time_ms: 4000, ..Default::default() }, JobControl::new(), |b| {
                b.records(&case, |_,_,_,_| Ok(()))?;
                std::thread::sleep(std::time::Duration::from_millis(1500));
                marker.store(true, Ordering::Relaxed);
                b.job.conn.query_row("WITH RECURSIVE t(x) AS(VALUES(1) UNION ALL SELECT x+1 FROM t WHERE x<1000000000)SELECT sum(x) FROM t", [], |r|r.get::<_,i64>(0)).map_err(sql)?;
                Ok(())
            }).unwrap();
        assert!(entered.load(Ordering::Relaxed));
        assert_eq!(job.summary.status, JobStatus::LimitReached);
        assert!(job.summary.reason.as_deref().unwrap().contains("deadline"));
        assert!(start.elapsed() < std::time::Duration::from_millis(5500));
    }
}
