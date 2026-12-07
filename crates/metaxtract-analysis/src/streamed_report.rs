//! Sequential investigation output backed by independent analysis stores.
//! Metadata is projected before it enters any report store or derived analysis.
use crate::{
    advanced_verification::{self, AdvancedVerification},
    disk_diff::{self, Comparison},
    duplicates::ContentFingerprint,
    hex, invalid,
    jobs::{
        Builder, JobControl, JobLimits, JobProgress, JobStatus, JobSummary, ScopedJob, SortKey,
        limited, sql,
    },
    reporting::{ReportFormat, ReportLanguage, ReportOptions, ReportOutput, ReportRecord},
    schema::*,
    scoped::{self, AnalysisKind, AnalysisOptions, ClusterHeader, ExactHeader, TrackHeader},
};
use metaxtract_storage::{CaseWorkspace, RecordQuery, SearchQuery, SigningIdentity};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{self, Write},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Instant,
};

const KINDS: [AnalysisKind; 6] = [
    AnalysisKind::Timeline,
    AnalysisKind::Findings,
    AnalysisKind::ExactDuplicates,
    AnalysisKind::VisualSimilarity,
    AnalysisKind::Geographic,
    AnalysisKind::ContentSimilarity,
];
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ReportLimits {
    pub job: JobLimits,
    pub max_total_input_bytes: u64,
    pub max_total_disk_bytes: u64,
    pub max_output_bytes: u64,
    pub max_wall_time_ms: u64,
}
impl Default for ReportLimits {
    fn default() -> Self {
        let job = JobLimits::default();
        Self {
            job,
            max_total_input_bytes: job.max_input_bytes,
            max_total_disk_bytes: job.max_disk_bytes,
            max_output_bytes: job.max_result_bytes,
            max_wall_time_ms: 900_000,
        }
    }
}
#[derive(Clone, Default)]
pub struct ReportControl {
    cancelled: Arc<AtomicBool>,
    active: Arc<Mutex<Option<(String, JobControl)>>>,
    output: Arc<AtomicU64>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Progress {
    pub phase: String,
    pub analysis: Option<JobProgress>,
    pub output_bytes: u64,
    pub cancelled: bool,
}
impl ReportControl {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
        if let Ok(active) = self.active.lock()
            && let Some((_, c)) = &*active
        {
            c.cancel();
        }
    }
    pub fn progress(&self) -> Progress {
        let active = self.active.lock().ok();
        let active = active.as_deref().and_then(|v| v.as_ref());
        Progress {
            phase: active
                .map(|v| v.0.clone())
                .unwrap_or_else(|| "preparing_or_writing".into()),
            analysis: active.map(|v| v.1.progress()),
            output_bytes: self.output.load(Ordering::Relaxed),
            cancelled: self.cancelled.load(Ordering::Relaxed),
        }
    }
    fn checkpoint(&self) -> io::Result<()> {
        if self.cancelled.load(Ordering::Relaxed) {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "report cancelled",
            ))
        } else {
            Ok(())
        }
    }
    fn start(&self, name: &str) -> io::Result<JobControl> {
        self.checkpoint()?;
        let c = JobControl::new();
        *self
            .active
            .lock()
            .map_err(|_| io::Error::other("report control lock poisoned"))? =
            Some((name.into(), c.clone()));
        if self.cancelled.load(Ordering::Relaxed) {
            c.cancel();
        }
        Ok(c)
    }
    fn idle(&self) -> io::Result<()> {
        *self
            .active
            .lock()
            .map_err(|_| io::Error::other("report control lock poisoned"))? = None;
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Coverage {
    pub status: JobStatus,
    pub reason: Option<String>,
    pub requested: bool,
    pub summary: Option<JobSummary>,
}
impl Coverage {
    fn not_run(reason: &str, requested: bool) -> Self {
        Self {
            status: JobStatus::NotRun,
            reason: Some(reason.into()),
            requested,
            summary: None,
        }
    }
    fn from(job: &ScopedJob) -> Self {
        let s = job.public_summary();
        Self {
            status: s.status,
            reason: s.reason.clone(),
            requested: true,
            summary: Some(s),
        }
    }
}
struct Budget {
    limits: ReportLimits,
    started: Instant,
    input: u64,
    disk: u64,
    peak_disk: u64,
    comparisons: u64,
    control: ReportControl,
}
impl Budget {
    fn checkpoint(&self) -> io::Result<()> {
        self.control.checkpoint()?;
        if self.started.elapsed().as_millis() >= u128::from(self.limits.max_wall_time_ms) {
            return Err(limited("overall report deadline reached"));
        }
        Ok(())
    }
    fn job_limits(&self) -> io::Result<JobLimits> {
        self.checkpoint()?;
        let mut l = self.limits.job;
        l.max_input_bytes = l
            .max_input_bytes
            .min(self.limits.max_total_input_bytes.saturating_sub(self.input));
        l.max_disk_bytes = l
            .max_disk_bytes
            .min(self.limits.max_total_disk_bytes.saturating_sub(self.disk));
        l.max_wall_time_ms =
            l.max_wall_time_ms
                .min(self.limits.max_wall_time_ms.saturating_sub(
                    self.started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
                ));
        if l.max_disk_bytes < 64 * 1024 {
            return Err(limited("report temporary disk budget reached"));
        }
        Ok(l)
    }
    fn retain(&mut self, s: &JobSummary) -> io::Result<()> {
        self.input = self
            .input
            .checked_add(s.input_bytes)
            .ok_or_else(|| limited("report input counter overflow"))?;
        self.peak_disk = self
            .peak_disk
            .max(self.disk + s.peak_disk_bytes.unwrap_or(s.disk_bytes));
        self.disk = self
            .disk
            .checked_add(s.disk_bytes)
            .ok_or_else(|| limited("report disk counter overflow"))?;
        self.comparisons = self.comparisons.saturating_add(s.comparisons);
        if self.disk > self.limits.max_total_disk_bytes
            || self.input > self.limits.max_total_input_bytes
        {
            return Err(limited("report aggregate resource budget reached"));
        }
        self.checkpoint()
    }
    fn metrics(&self) -> Value {
        json!({"charged_input_bytes":self.input,"retained_disk_bytes":self.disk,"observed_scratch_peak_bytes_at_metrics_write":self.peak_disk.max(self.disk+self.control.output.load(Ordering::Relaxed)),"comparisons":self.comparisons,"elapsed_ms_at_metrics_write":self.started.elapsed().as_millis().min(u128::from(u64::MAX))as u64,"limits":self.limits})
    }
}
pub struct StreamedReport {
    header: Value,
    records: ScopedJob,
    jobs: BTreeMap<AnalysisKind, ScopedJob>,
    comparison: Option<Comparison>,
    budget: Budget,
    options: ReportOptions,
}
impl StreamedReport {
    pub fn header(&self) -> &Value {
        &self.header
    }
    pub fn source_current(&self) -> io::Result<()> {
        self.budget.checkpoint()?;
        self.records.source_current()?;
        for j in self.jobs.values() {
            j.source_current()?;
        }
        if let Some(j) = &self.comparison {
            j.source_current()?;
        }
        self.budget.checkpoint()
    }
    pub fn temporary_paths(&self) -> Vec<std::path::PathBuf> {
        let mut paths = vec![self.records.temporary_path().to_owned()];
        paths.extend(self.jobs.values().map(|j| j.temporary_path().to_owned()));
        if let Some(c) = &self.comparison {
            paths.push(c.temporary_path().to_owned());
        }
        paths
    }
}
fn require_records(job: &ScopedJob) -> io::Result<()> {
    match job.summary().status {
        JobStatus::Complete => Ok(()),
        JobStatus::Cancelled => Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "report metadata projection cancelled",
        )),
        JobStatus::LimitReached => Err(limited(
            "report metadata projection reached its resource budget",
        )),
        _ => Err(invalid(
            job.summary()
                .reason
                .as_deref()
                .unwrap_or("report metadata projection failed"),
        )),
    }
}
/// Build private, paged stores. A limited optional analysis does not erase other
/// results; metadata/case validation is essential and must complete before output.
#[allow(clippy::too_many_arguments)]
pub fn build(
    case: &CaseWorkspace,
    query: &SearchQuery,
    options: &ReportOptions,
    baseline: Option<&SearchQuery>,
    content_requested: bool,
    limits: ReportLimits,
    control: ReportControl,
    mut fingerprint: impl FnMut(
        &ExtractionRecord,
        &JobControl,
        u64,
    ) -> io::Result<Option<ContentFingerprint>>,
) -> io::Result<StreamedReport> {
    if options.title.is_empty()
        || options.title.len() > 4096
        || options.analyst.len() > 4096
        || options.title.contains('\0')
        || options.analyst.contains('\0')
        || limits.max_wall_time_ms == 0
    {
        return Err(invalid("invalid streamed report options"));
    }
    if let Some(p) = &options.redaction {
        p.validate()?;
    }
    let mut budget = Budget {
        limits,
        started: Instant::now(),
        input: 0,
        disk: 0,
        peak_disk: 0,
        comparisons: 0,
        control,
    };
    let analysis_options = AnalysisOptions {
        redaction: options.redaction.clone(),
        cluster_radius_meters: options.cluster_radius_meters,
        track_groups: options.track_groups.clone(),
        ..Default::default()
    };
    let mut scan = None;
    let mut statistics = None;
    let mut full_count = 0;
    let records = ScopedJob::build(
        case,
        query,
        "report_records",
        json!({"redaction":options.redaction}),
        budget.job_limits()?,
        budget.control.start("metadata_projection")?,
        |b| {
            let source = &b.job.source_reader;
            scan = source.scan_info(&query.records.scan_id)?;
            let receipt = source.scan_receipt_bounded_with_size(
                &query.records.scan_id,
                "application.summary",
                b.job
                    .summary
                    .limits
                    .record_limits()
                    .max_bytes
                    .min(b.remaining_input_bytes().min(usize::MAX as u64) as usize),
            )?;
            full_count = source.count_records(&RecordQuery::new(&query.records.scan_id))?;
            if let Some((value, bytes)) = receipt {
                b.job.summary.input_bytes += bytes as u64;
                statistics = Some(value);
            }
            b.job.conn.execute_batch("CREATE INDEX report_record_ids ON items(record_id,n1) WHERE section='records';").map_err(sql)?;
            b.records(case, |b, id, ordinal, original| {
                presentation(b, id, ordinal, original, &analysis_options)
            })
        },
    )?;
    require_records(&records)?;
    budget.retain(records.summary())?;
    records.compact_cache()?;
    let mut scan = scan.ok_or_else(|| invalid("report scan does not exist"))?;
    if options.redaction.is_some() {
        scan.source = "[withheld]".into();
        scan.imported_from = None;
        statistics = statistics.map(|s| {
            let mut counts = serde_json::Map::new();
            for key in [
                "discovered",
                "completed",
                "failed",
                "unstable",
                "notices",
                "bytes_hashed",
            ] {
                if let Some(v) = s
                    .get("summary")
                    .and_then(|v| v.get(key))
                    .and_then(Value::as_u64)
                {
                    counts.insert(key.into(), v.into());
                }
            }
            json!({"summary":counts})
        });
    }
    let mut jobs = BTreeMap::new();
    let mut coverage = BTreeMap::new();
    coverage.insert("records".to_owned(), Coverage::from(&records));
    for kind in KINDS {
        if kind == AnalysisKind::ContentSimilarity && !content_requested {
            coverage.insert(
                kind.name().into(),
                Coverage::not_run("not_requested", false),
            );
            continue;
        }
        let job_limits = match budget.job_limits() {
            Ok(l) => l,
            Err(e) if budget.disk + 64 * 1024 > budget.limits.max_total_disk_bytes => {
                coverage.insert(kind.name().into(), Coverage::not_run(&e.to_string(), true));
                continue;
            }
            Err(e) => return Err(e),
        };
        let job = scoped::run_with_fingerprints(
            case,
            query,
            kind,
            &analysis_options,
            job_limits,
            budget.control.start(kind.name())?,
            &mut fingerprint,
        )?;
        if job.summary().scope.case_id != records.summary().scope.case_id
            || job.summary().scope.revision != records.summary().scope.revision
            || job.summary().scope.anchor != records.summary().scope.anchor
        {
            return Err(invalid("case changed between report analyses"));
        }
        budget.retain(job.summary())?;
        coverage.insert(kind.name().into(), Coverage::from(&job));
        job.compact_cache()?;
        jobs.insert(kind, job);
    }
    let comparison = if let Some(before) = baseline {
        let job = disk_diff::compare(
            case,
            before,
            query,
            &disk_diff::ComparisonOptions {
                redaction: options.redaction.clone(),
            },
            budget.job_limits()?,
            budget.control.start("scan_comparison")?,
        )?;
        budget.retain(job.summary())?;
        coverage.insert(
            "comparison".into(),
            Coverage {
                status: job.summary().status,
                reason: job.summary().reason.clone(),
                requested: true,
                summary: Some(job.public_summary()),
            },
        );
        job.compact_cache()?;
        Some(job)
    } else {
        coverage.insert(
            "comparison".into(),
            Coverage::not_run("not_requested", false),
        );
        None
    };
    if let Some(expected) = &options.expected_anchor {
        let l = budget.job_limits()?;
        let c = budget.control.start("independent_anchor")?;
        let c2 = c.clone();
        let (_, usage) = case.verify_integrity_controlled(
            Some(expected),
            metaxtract_storage::IntegrityLimits {
                max_working_bytes: l.max_working_bytes,
                max_temporary_bytes: l.max_disk_bytes,
                max_payload_read_bytes: l.max_input_bytes,
            },
            move || c2.checkpoint_with_limits(l),
        )?;
        budget.input = budget.input.saturating_add(usage.payload_read_bytes);
        budget.peak_disk = budget.peak_disk.max(budget.disk + usage.temporary_bytes);
    }
    budget.control.idle()?;
    let partial = coverage
        .values()
        .any(|v| v.requested && v.status != JobStatus::Complete);
    let scope = &records.summary().scope;
    let statuses: BTreeMap<_, _> = records
        .summary()
        .counts
        .iter()
        .filter_map(|(key, value)| key.strip_prefix("records.").map(|key| (key, *value)))
        .collect();
    let severities: BTreeMap<_, _> = records
        .summary()
        .counts
        .iter()
        .filter_map(|(key, value)| key.strip_prefix("severity.").map(|key| (key, *value)))
        .collect();
    let header = json!({"format":"metaxtract-investigation-report-v2","title":options.title,"analyst":options.analyst,"generated_unix_seconds":options.generated_unix_seconds,"language":options.language,"case_id":scope.case_id,"case_revision":scope.revision,"scan_id":scope.scan_id,"scan":scan,"scan_statistics":statistics,"anchor":scope.anchor,"case_state_verified":true,"independently_anchored_prefix":options.expected_anchor.is_some(),"query":if options.redaction.is_some(){None}else{Some(query)},"selection_sha256":hex(&Sha256::digest(serde_json::to_vec(query).map_err(io::Error::other)?)),"redaction_profile":options.redaction.as_ref().map(|p|p.name.as_str()),"coverage":{"full_scan_records":full_count,"selected_records":records.summary().total_records,"excluded_records":full_count.saturating_sub(records.summary().total_records),"status_counts":statuses,"findings_by_severity":severities,"analyses":coverage,"original_evidence_included":false},"status":if partial{"Partial"}else{"Complete"},"completeness_scope":"requested analysis coverage; cryptographic verdicts remain separate","limitations":["Findings and similarity are evidence-linked rules and heuristics, not proof of forgery, authorship or malware. / 발견 사항과 유사도는 근거가 연결된 규칙·추정이며 위조·작성자·악성코드를 확정하지 않습니다.","Partial dates, missing time zones and unavailable previews remain coverage gaps. Radius clusters retain the existing connected-component meaning. / 부분 날짜·미확인 시간대·없는 미리보기는 검사 공백이며 반경 군집의 연결 성분 의미를 유지합니다.","Cryptographic signature, assertion, binding, trust and provenance states are separate and do not establish document truth. / 암호학적 서명·assertion·내용 결합·신뢰·출처 상태는 구분하며 문서 내용의 진실을 보장하지 않습니다.","Case consistency needs an independently trusted anchor or signature for authentication. / 케이스 일관성과 별개로 인증에는 독립적으로 신뢰한 기준점이나 서명이 필요합니다.","Redaction applies before derivation; review remaining fields and user-supplied report text. / 비식별화는 파생 계산 전에 적용하며 남은 필드와 직접 입력한 보고서 문구도 검토해야 합니다."]});
    let report = StreamedReport {
        header,
        records,
        jobs,
        comparison,
        budget,
        options: options.clone(),
    };
    report.source_current()?;
    Ok(report)
}
fn presentation(
    b: &mut Builder,
    id: i64,
    ordinal: u64,
    original: ExtractionRecord,
    o: &AnalysisOptions,
) -> io::Result<()> {
    let limits = b.job.summary.limits.record_limits();
    let original_hash = if o.redaction.as_ref().is_some_and(|p| p.omit_digests) {
        None
    } else {
        Some(hex(&Sha256::digest(
            serde_json::to_vec(&original).map_err(io::Error::other)?,
        )))
    };
    let projected = if let Some(p) = &o.redaction {
        let alias = EvidencePath::root(
            RelativePath::parse(format!("evidence-{}.bin", ordinal + 1))
                .map_err(io::Error::other)?,
        );
        crate::redaction::preview(&original, p, Some(alias), limits)?.record
    } else {
        original
    };
    let original_claims = projected.claims.clone();
    let (record, normalization, validation) = crate::reporting::prepare(projected, limits)?;
    let advanced =
        advanced_verification::assess(&record, ordinal + 1, o.redaction.as_ref(), limits)?;
    if advanced.has_evidence() {
        b.emit_from(
            "advanced_verification",
            SortKey {
                n1: ordinal as i64,
                ..Default::default()
            },
            &advanced,
            Some(id),
        )?;
    }
    b.count(&format!("records.{:?}", record.status), 1);
    let found = crate::findings::classify(&record, limits)?;
    for f in &found {
        b.count(&format!("severity.{:?}", f.severity), 1);
    }
    let r = ReportRecord {
        ordinal: ordinal + 1,
        path: record.source.path.clone(),
        original_record_sha256: original_hash,
        metadata: crate::diff::view(&record),
        original_claims,
        analyzed_claims: record.claims.clone(),
        lineage: crate::provenance::field_lineage(&record, limits)?,
        findings: found,
        normalization_issues: normalization.issues,
        validation_issues: validation.issues,
        encodings: normalization.encodings,
    };
    let mut value = serde_json::to_value(r).map_err(io::Error::other)?;
    value["case_record_id"] = id.into();
    b.emit_from(
        "records",
        SortKey {
            n1: ordinal as i64,
            ..Default::default()
        },
        &value,
        Some(id),
    )
}
struct HashWriter<'a> {
    file: &'a mut std::fs::File,
    sha: Sha256,
    bytes: u64,
    limit: u64,
    control: ReportControl,
    started: Instant,
    deadline: u64,
}
impl Write for HashWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.control.checkpoint()?;
        if self.started.elapsed().as_millis() >= u128::from(self.deadline) {
            return Err(limited("overall report deadline reached"));
        }
        if buf.len() as u64 > self.limit.saturating_sub(self.bytes) {
            return Err(limited("report output byte budget reached"));
        }
        let n = self.file.write(buf)?;
        self.sha.update(&buf[..n]);
        self.bytes += n as u64;
        self.control.output.store(self.bytes, Ordering::Relaxed);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}
impl StreamedReport {
    pub fn write(
        &mut self,
        destination: impl AsRef<Path>,
        format: ReportFormat,
        signer: Option<&SigningIdentity>,
    ) -> io::Result<ReportOutput> {
        self.source_current()?;
        let destination = destination.as_ref();
        let parent = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        let (bytes, sha256) = {
            let mut out = HashWriter {
                file: temp.as_file_mut(),
                sha: Sha256::new(),
                bytes: 0,
                limit: self.budget.limits.max_output_bytes.min(
                    self.budget
                        .limits
                        .max_total_disk_bytes
                        .saturating_sub(self.budget.disk),
                ),
                control: self.budget.control.clone(),
                started: self.budget.started,
                deadline: self.budget.limits.max_wall_time_ms,
            };
            match format {
                ReportFormat::Json => self.write_json(&mut out)?,
                ReportFormat::Html => self.write_html(&mut out)?,
            }
            out.flush()?;
            (out.bytes, hex(&out.sha.finalize()))
        };
        temp.as_file().sync_all()?;
        self.budget.peak_disk = self.budget.peak_disk.max(self.budget.disk + bytes);
        let signed_manifest = json!({"format":"metaxtract-report-digest-v1","report_format":format,"report_schema":"metaxtract-investigation-report-v2","bytes":bytes,"sha256":sha256,"case_id":self.header["case_id"],"case_revision":self.header["case_revision"],"anchor":self.header["anchor"],"selection_sha256":self.header["selection_sha256"],"status":self.header["status"]});
        let signature = signer
            .map(|s| serde_json::to_vec(&signed_manifest).map(|v| s.sign_manifest(&v)))
            .transpose()
            .map_err(io::Error::other)?;
        self.source_current()?;
        temp.persist_noclobber(destination).map_err(|e| e.error)?;
        #[cfg(unix)]
        std::fs::File::open(parent)?.sync_all()?;
        Ok(ReportOutput {
            bytes,
            sha256,
            signed_manifest,
            signature,
        })
    }
    fn write_json(&mut self, out: &mut impl Write) -> io::Result<()> {
        out.write_all(b"{")?;
        let mut first = true;
        for (k, v) in self
            .header
            .as_object()
            .ok_or_else(|| invalid("invalid report header"))?
        {
            if !first {
                out.write_all(b",")?;
            }
            first = false;
            serde_json::to_writer(&mut *out, k).map_err(io::Error::other)?;
            out.write_all(b":")?;
            serde_json::to_writer(&mut *out, v).map_err(io::Error::other)?;
        }
        for section in ["records", "advanced_verification"] {
            write!(out, ",\"{section}\":")?;
            array(out, &self.records, section, None, &self.budget, |v, _| v)?;
        }
        for (kind, section) in [
            (AnalysisKind::Timeline, "timeline"),
            (AnalysisKind::Findings, "findings"),
            (AnalysisKind::VisualSimilarity, "visually_similar"),
            (AnalysisKind::ContentSimilarity, "content_similar"),
            (AnalysisKind::Geographic, "locations"),
        ] {
            write!(out, ",\"{section}\":")?;
            if let Some(j) = self.readable(kind) {
                array(out, j, section, None, &self.budget, |mut v, id| {
                    if let Some(id) = id
                        && v.is_object()
                    {
                        v["case_record_id"] = id.into();
                    }
                    v
                })?;
            } else {
                out.write_all(b"[]")?;
            }
        }
        out.write_all(b",\"exact_duplicates\":[")?;
        if let Some(j) = self.readable(AnalysisKind::ExactDuplicates) {
            let mut first = true;
            each(j, "exact_duplicates", None, &self.budget, |v, _| {
                let h: ExactHeader = serde_json::from_value(v).map_err(io::Error::other)?;
                if !first {
                    out.write_all(b",")?;
                }
                first = false;
                out.write_all(b"{\"algorithm\":")?;
                serde_json::to_writer(&mut *out, &h.algorithm).map_err(io::Error::other)?;
                write!(
                    out,
                    ",\"digest\":\"{}\",\"size_bytes\":{},\"member_count\":{},\"paths\":",
                    h.digest, h.size_bytes, h.member_count
                )?;
                array(
                    out,
                    j,
                    "exact_members",
                    Some(&h.group),
                    &self.budget,
                    |v, _| v["path"].clone(),
                )?;
                out.write_all(b"}")
            })?;
        }
        out.write_all(b"],\"clusters\":[")?;
        if let Some(j) = self.readable(AnalysisKind::Geographic) {
            let mut first = true;
            each(j, "clusters", None, &self.budget, |v, _| {
                let h: ClusterHeader = serde_json::from_value(v).map_err(io::Error::other)?;
                if !first {
                    out.write_all(b",")?;
                }
                first = false;
                out.write_all(b"{\"centroid\":")?;
                serde_json::to_writer(&mut *out, &h.centroid).map_err(io::Error::other)?;
                write!(out, ",\"member_count\":{},\"members\":", h.member_count)?;
                array(
                    out,
                    j,
                    "cluster_members",
                    Some(&h.group),
                    &self.budget,
                    |v, _| v["sample_index"].clone(),
                )?;
                out.write_all(b"}")
            })?;
        }
        out.write_all(b"],\"tracks\":{\"segments\":[")?;
        if let Some(j) = self.readable(AnalysisKind::Geographic) {
            let mut first = true;
            each(j, "tracks", None, &self.budget, |v, _| {
                let h: TrackHeader = serde_json::from_value(v).map_err(io::Error::other)?;
                if !first {
                    out.write_all(b",")?;
                }
                first = false;
                out.write_all(b"{\"group\":")?;
                serde_json::to_writer(&mut *out, &h.name).map_err(io::Error::other)?;
                write!(
                    out,
                    ",\"distance_meters\":{},\"samples\":",
                    h.distance_meters
                )?;
                array(
                    out,
                    j,
                    "track_members",
                    Some(&h.group),
                    &self.budget,
                    |v, _| v["sample_index"].clone(),
                )?;
                out.write_all(b",\"speed_outliers\":")?;
                array(
                    out,
                    j,
                    "track_outliers",
                    Some(&h.group),
                    &self.budget,
                    |v, _| v,
                )?;
                out.write_all(b"}")
            })?;
        }
        out.write_all(b"],\"unresolved\":")?;
        if let Some(j) = self.readable(AnalysisKind::Geographic) {
            array(out, j, "track_unresolved", None, &self.budget, |v, _| v)?;
        } else {
            out.write_all(b"[]")?;
        }
        out.write_all(b"},\"invalid_locations\":")?;
        if let Some(j) = self.readable(AnalysisKind::Geographic) {
            array(out, j, "geo_issues", None, &self.budget, |v, _| v)?;
        } else {
            out.write_all(b"[]")?;
        }
        out.write_all(b",\"comparison\":")?;
        self.write_comparison(out)?;
        out.write_all(b",\"resource_use\":")?;
        serde_json::to_writer(&mut *out, &self.budget.metrics()).map_err(io::Error::other)?;
        out.write_all(b"}")
    }
    fn readable(&self, kind: AnalysisKind) -> Option<&ScopedJob> {
        self.jobs.get(&kind).filter(|j| {
            matches!(
                j.summary().status,
                JobStatus::Complete | JobStatus::LimitReached | JobStatus::Cancelled
            )
        })
    }
    fn write_comparison(&mut self, out: &mut impl Write) -> io::Result<()> {
        let Some(job) = &self.comparison else {
            return out.write_all(b"null");
        };
        if !matches!(
            job.summary().status,
            JobStatus::Complete | JobStatus::LimitReached | JobStatus::Cancelled
        ) {
            return out.write_all(b"null");
        }
        out.write_all(b"{")?;
        for (n, section) in ["added", "removed", "relocations"].iter().enumerate() {
            if n > 0 {
                out.write_all(b",")?;
            }
            write!(out, "\"{section}\":[")?;
            let mut first = true;
            let mut offset = 0;
            loop {
                self.budget.checkpoint()?;
                let page = job.page(section, offset, 64)?;
                for mut v in page.items {
                    if !first {
                        out.write_all(b",")?;
                    }
                    first = false;
                    if *section != "relocations" {
                        v = v["path"].clone();
                    }
                    serde_json::to_writer(&mut *out, &v).map_err(io::Error::other)?;
                }
                if let Some(n) = page.next_offset {
                    offset = n
                } else {
                    break;
                }
            }
            out.write_all(b"]")?;
        }
        out.write_all(b",\"changed\":[")?;
        let mut first = true;
        let mut offset = 0;
        loop {
            self.budget.checkpoint()?;
            let page = job.page("changed", offset, 64)?;
            for v in page.items {
                let change: disk_diff::Change =
                    serde_json::from_value(v).map_err(io::Error::other)?;
                if !first {
                    out.write_all(b",")?;
                }
                first = false;
                out.write_all(b"{\"before_path\":")?;
                serde_json::to_writer(&mut *out, &change.before_path).map_err(io::Error::other)?;
                out.write_all(b",\"after_path\":")?;
                serde_json::to_writer(&mut *out, &change.after_path).map_err(io::Error::other)?;
                write!(
                    out,
                    ",\"before_record_id\":{},\"after_record_id\":{},\"content_changed\":",
                    change.before_record_id, change.after_record_id
                )?;
                serde_json::to_writer(&mut *out, &change.content_changed)
                    .map_err(io::Error::other)?;
                for (section, name) in [
                    (disk_diff::DetailSection::Fields, "fields"),
                    (disk_diff::DetailSection::Claims, "claims"),
                ] {
                    write!(out, ",\"{name}\":[")?;
                    let mut start = 0;
                    let mut one = true;
                    loop {
                        if change.detail_input_bytes
                            > self
                                .budget
                                .limits
                                .max_total_input_bytes
                                .saturating_sub(self.budget.input)
                        {
                            return Err(limited("report detail input budget reached"));
                        }
                        let c = self.budget.control.start("comparison_details")?;
                        let detail = job.detail(
                            change.before_record_id,
                            change.after_record_id,
                            section,
                            start,
                            128,
                            c,
                        )?;
                        self.budget.input = self.budget.input.saturating_add(detail.input_bytes);
                        self.budget.comparisons =
                            self.budget.comparisons.saturating_add(detail.comparisons);
                        if self.budget.input > self.budget.limits.max_total_input_bytes {
                            return Err(limited("report detail input budget reached"));
                        }
                        for item in detail.items {
                            self.budget.checkpoint()?;
                            if !one {
                                out.write_all(b",")?;
                            }
                            one = false;
                            serde_json::to_writer(&mut *out, &item).map_err(io::Error::other)?;
                        }
                        if let Some(n) = detail.next_offset {
                            start = n
                        } else {
                            break;
                        }
                    }
                    out.write_all(b"]")?;
                }
                out.write_all(b"}")?;
            }
            if let Some(n) = page.next_offset {
                offset = n
            } else {
                break;
            }
        }
        out.write_all(b"]}")?;
        self.budget.control.idle()
    }
    fn record_link(&self, out: &mut impl Write, id: Option<i64>) -> io::Result<()> {
        if let Some(id) = id {
            use rusqlite::OptionalExtension;
            let ordinal: Option<u64> = self
                .records
                .conn
                .query_row(
                    "SELECT n1+1 FROM items WHERE section='records' AND record_id=?1 LIMIT 1",
                    [id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(sql)?;
            if let Some(ordinal) = ordinal {
                write!(
                    out,
                    "<a href=\"#record-{ordinal}\">{} {id}</a>",
                    escape(&self.options.language.text("Case record", "케이스 레코드"))
                )?;
            } else {
                write!(
                    out,
                    "{} {id}",
                    escape(&self.options.language.text(
                        "Case record outside this selection",
                        "현재 선택 밖의 케이스 레코드"
                    ))
                )?;
            }
        }
        Ok(())
    }
    fn write_html(&mut self, out: &mut impl Write) -> io::Result<()> {
        let language = self.options.language;
        let t = |en: &str, kr: &str| escape(&language.text(en, kr));
        write!(
            out,
            "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\"><title>{}</title><style>body{{font:15px/1.6 system-ui;background:#f4f6fa;color:#172033}}main{{max-width:1100px;margin:24px auto;background:white;padding:24px}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #d7deea;padding:8px;text-align:left}}pre{{white-space:pre-wrap;overflow-wrap:anywhere}}details{{margin:12px 0}}h2{{border-top:2px solid #e2e8f0;padding-top:16px}}</style></head><body><main><h1>{}</h1><h2>{}</h2><pre>{}</pre>",
            if matches!(language, ReportLanguage::Korean) {
                "ko"
            } else {
                "en"
            },
            escape(&self.options.title),
            escape(&self.options.title),
            t("Scope, status and limitations", "범위·상태·한계"),
            escape(&serde_json::to_string_pretty(&self.header).map_err(io::Error::other)?)
        )?;
        each(&self.records, "records", None, &self.budget, |v, id| {
            let ordinal = v["ordinal"]
                .as_u64()
                .ok_or_else(|| invalid("missing report ordinal"))?;
            write!(
                out,
                "<section id=\"record-{ordinal}\"><h2>{} {ordinal}</h2>",
                t("Evidence record", "근거 레코드")
            )?;
            self.record_link(out, id)?;
            write!(
                out,
                "<details><summary>{}</summary><pre>{}</pre></details></section>",
                t(
                    "Metadata, claims, lineage and findings",
                    "메타데이터·주장·계보·발견 사항"
                ),
                escape(&serde_json::to_string_pretty(&v).map_err(io::Error::other)?)
            )
        })?;
        each(
            &self.records,
            "advanced_verification",
            None,
            &self.budget,
            |v, id| {
                let advanced: AdvancedVerification =
                    serde_json::from_value(v).map_err(io::Error::other)?;
                write!(out, "<h2>{}</h2>", t("Advanced verification", "고급 검증"))?;
                self.record_link(out, id)?;
                crate::reporting::write_advanced_tables(out, language, &advanced)?;
                write!(
                    out,
                    "<details><summary>{}</summary><pre>{}</pre></details>",
                    t(
                        "Verification evidence and explicit limits",
                        "검증 근거와 명시적 한계"
                    ),
                    escape(&serde_json::to_string_pretty(&advanced).map_err(io::Error::other)?)
                )
            },
        )?;
        for (kind, sections) in [
            (AnalysisKind::Timeline, &["timeline"][..]),
            (AnalysisKind::Findings, &["findings"][..]),
            (
                AnalysisKind::ExactDuplicates,
                &["exact_duplicates", "exact_members"][..],
            ),
            (AnalysisKind::VisualSimilarity, &["visually_similar"][..]),
            (AnalysisKind::ContentSimilarity, &["content_similar"][..]),
            (
                AnalysisKind::Geographic,
                &[
                    "locations",
                    "geo_issues",
                    "clusters",
                    "cluster_members",
                    "tracks",
                    "track_members",
                    "track_outliers",
                    "track_unresolved",
                ][..],
            ),
        ] {
            write!(out, "<h2>{}</h2>", escape(kind.name()))?;
            if let Some(j) = self.readable(kind) {
                for section in sections {
                    write!(
                        out,
                        "<h3>{}</h3><table><tr><th>{}</th><th>{}</th></tr>",
                        escape(section),
                        t("Evidence", "근거"),
                        t("Result", "결과")
                    )?;
                    each(j, section, None, &self.budget, |v, id| {
                        out.write_all(b"<tr><td>")?;
                        self.record_link(out, id)?;
                        write!(
                            out,
                            "</td><td><pre>{}</pre></td></tr>",
                            escape(&serde_json::to_string(&v).map_err(io::Error::other)?)
                        )
                    })?;
                    out.write_all(b"</table>")?;
                }
            }
        }
        write!(out, "<h2>{}</h2><pre>", t("Scan comparison", "스캔 비교"))?;
        // Comparison JSON is escaped as it is written; no complete result string.
        {
            let mut escaped = HtmlWriter(out);
            self.write_comparison(&mut escaped)?;
        }
        write!(
            out,
            "</pre><h2>{}</h2><pre>{}</pre></main></body></html>",
            t("Measured resource use", "측정한 자원 사용"),
            escape(
                &serde_json::to_string_pretty(&self.budget.metrics()).map_err(io::Error::other)?
            )
        )
    }
}
fn each(
    job: &ScopedJob,
    section: &str,
    group: Option<&str>,
    budget: &Budget,
    mut consume: impl FnMut(Value, Option<i64>) -> io::Result<()>,
) -> io::Result<()> {
    let mut offset = 0;
    loop {
        budget.checkpoint()?;
        let page = job.page_group(section, group, offset, 64)?;
        for (v, id) in page.items.into_iter().zip(page.record_ids) {
            budget.checkpoint()?;
            consume(v, id)?;
        }
        if let Some(n) = page.next_offset {
            offset = n
        } else {
            break;
        }
    }
    Ok(())
}
fn array(
    out: &mut impl Write,
    job: &ScopedJob,
    section: &str,
    group: Option<&str>,
    budget: &Budget,
    mut project: impl FnMut(Value, Option<i64>) -> Value,
) -> io::Result<()> {
    out.write_all(b"[")?;
    let mut first = true;
    each(job, section, group, budget, |v, id| {
        if !first {
            out.write_all(b",")?;
        }
        first = false;
        serde_json::to_writer(&mut *out, &project(v, id)).map_err(io::Error::other)
    })?;
    out.write_all(b"]")
}
fn escape(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '&' => "&amp;".into(),
            '<' => "&lt;".into(),
            '>' => "&gt;".into(),
            '"' => "&quot;".into(),
            '\'' => "&#39;".into(),
            c if c.is_control() && !matches!(c, '\n' | '\r' | '\t') => "\u{fffd}".into(),
            c => c.to_string(),
        })
        .collect()
}
struct HtmlWriter<'a, W>(&'a mut W);
impl<W: Write> Write for HtmlWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // Escape JSON's ASCII markup bytes without decoding arbitrary UTF-8 chunks.
        let mut begin = 0;
        for (i, b) in buf.iter().enumerate() {
            let replacement = match b {
                b'&' => Some(b"&amp;".as_slice()),
                b'<' => Some(b"&lt;".as_slice()),
                b'>' => Some(b"&gt;".as_slice()),
                _ => None,
            };
            if let Some(r) = replacement {
                self.0.write_all(&buf[begin..i])?;
                self.0.write_all(r)?;
                begin = i + 1;
            }
        }
        self.0.write_all(&buf[begin..])?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
