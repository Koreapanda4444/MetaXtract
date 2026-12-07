//! Shared desktop/CLI entry points for independent, revision-bound analysis.
use crate::{
    analysis::{
        self,
        jobs::{JobControl, JobLimits, ScopedJob},
        scoped::{AnalysisKind, AnalysisOptions},
    },
    core::scan::{FileStamp, ScanRoot, SymlinkPolicy},
    schema::*,
    storage::{AuditAnchor, CaseWorkspace, SearchQuery},
};
use std::{
    io::{self, Read},
    path::PathBuf,
};

#[derive(Clone, Debug)]
pub struct ScopePin {
    pub case_id: String,
    pub revision: u64,
    pub anchor: AuditAnchor,
}
impl ScopePin {
    pub fn capture(case: &CaseWorkspace) -> io::Result<Self> {
        let (case_id, revision) = case.identity_revision()?;
        let anchor = case.audit_head()?;
        let pin = Self {
            case_id,
            revision,
            anchor,
        };
        pin.check(case)?;
        Ok(pin)
    }
    pub fn check(&self, case: &CaseWorkspace) -> io::Result<()> {
        if case.identity_revision()? != (self.case_id.clone(), self.revision)
            || case.audit_head()? != self.anchor
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "case changed after the analysis request was selected",
            ));
        }
        Ok(())
    }
}
#[derive(Clone, Debug)]
pub struct AnalysisRequest {
    pub pin: ScopePin,
    pub query: SearchQuery,
    pub kind: AnalysisKind,
    pub options: AnalysisOptions,
    pub limits: JobLimits,
    /// Only an explicitly supplied file/directory is authorized for content reads.
    pub content_source: Option<PathBuf>,
}
impl AnalysisRequest {
    pub fn new(case: &CaseWorkspace, query: SearchQuery, kind: AnalysisKind) -> io::Result<Self> {
        query.validate()?;
        Ok(Self {
            pin: ScopePin::capture(case)?,
            query,
            kind,
            options: Default::default(),
            limits: Default::default(),
            content_source: None,
        })
    }
}
struct CheckedReader<'a> {
    file: &'a mut std::fs::File,
    control: JobControl,
    limits: JobLimits,
    remaining: u64,
}
impl Read for CheckedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.control.checkpoint_with_limits(self.limits)?;
        let size = buf
            .len()
            .min(self.remaining.saturating_add(1).min(usize::MAX as u64) as usize);
        let n = self.file.read(&mut buf[..size])?;
        self.control.record_evidence_read(n as u64)?;
        if n as u64 > self.remaining {
            return Err(analysis::jobs::limited(
                "analysis evidence read budget reached",
            ));
        }
        self.remaining -= n as u64;
        self.control.checkpoint_with_limits(self.limits)?;
        Ok(n)
    }
}
pub(crate) struct FingerprintSource {
    content_source: Option<PathBuf>,
    limits: JobLimits,
    root: Option<std::sync::Arc<ScanRoot>>,
}
impl FingerprintSource {
    pub(crate) fn new(content_source: Option<PathBuf>, limits: JobLimits) -> Self {
        Self {
            content_source,
            limits,
            root: None,
        }
    }
    pub(crate) fn fingerprint(
        &mut self,
        record: &ExtractionRecord,
        control: &JobControl,
        remaining: u64,
    ) -> io::Result<Option<analysis::duplicates::ContentFingerprint>> {
        control.checkpoint_with_limits(self.limits)?;
        let Some(path) = &self.content_source else {
            return Ok(None);
        };
        if record.source.kind != SourceKind::File || record.source.path.depth() != 0 {
            return Ok(None);
        }
        if self.root.is_none() {
            self.root = Some(ScanRoot::open(path, SymlinkPolicy::Skip)?);
        }
        let root = self.root.as_ref().expect("initialized explicit source");
        let mut input = root.open_evidence(record.source.path.root_path())?;
        if input.stamp.size_bytes != record.source.identity.size_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "content source size differs from recorded evidence",
            ));
        }
        if input.stamp.size_bytes > remaining {
            return Err(analysis::jobs::limited(
                "analysis evidence read budget reached",
            ));
        }
        let mut limits = self.limits.record_limits();
        limits.max_fields = limits.max_fields.min(limits.max_bytes / 128);
        let fingerprint = analysis::duplicates::fingerprint_content_with_limit(
            CheckedReader {
                file: &mut input.file,
                control: control.clone(),
                limits: self.limits,
                remaining,
            },
            record,
            remaining,
            limits,
        )?;
        control.checkpoint_with_limits(self.limits)?;
        if FileStamp::read(&input.file)? != input.stamp
            || root.open_evidence(record.source.path.root_path())?.stamp != input.stamp
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "content source changed during fingerprinting",
            ));
        }
        Ok(Some(fingerprint))
    }
}

pub fn run(
    case: &CaseWorkspace,
    request: &AnalysisRequest,
    control: JobControl,
) -> io::Result<ScopedJob> {
    request.pin.check(case)?;
    let mut source = FingerprintSource::new(request.content_source.clone(), request.limits);
    let job = analysis::scoped::run_with_fingerprints(
        case,
        &request.query,
        request.kind,
        &request.options,
        request.limits,
        control,
        |record, control, remaining| source.fingerprint(record, control, remaining),
    )?;
    if job.summary().scope.case_id != request.pin.case_id
        || job.summary().scope.revision != request.pin.revision
        || job.summary().scope.anchor != request.pin.anchor
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "analysis result belongs to a different case revision",
        ));
    }
    Ok(job)
}
pub fn compare(
    case: &CaseWorkspace,
    pin: &ScopePin,
    before: &SearchQuery,
    after: &SearchQuery,
    options: &analysis::disk_diff::ComparisonOptions,
    limits: JobLimits,
    control: JobControl,
) -> io::Result<analysis::disk_diff::Comparison> {
    pin.check(case)?;
    let job = analysis::disk_diff::compare(case, before, after, options, limits, control)?;
    if job.summary().scope.case_id != pin.case_id
        || job.summary().scope.revision != pin.revision
        || job.summary().scope.anchor != pin.anchor
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "comparison belongs to a different case revision",
        ));
    }
    Ok(job)
}
/// Geographic export consumes every page, independent of displayed page size.
pub fn export_geography(
    job: &ScopedJob,
    path: &std::path::Path,
    kml: bool,
    control: JobControl,
) -> io::Result<u64> {
    if job.summary().scope.operation != "geographic"
        || job.summary().status != analysis::jobs::JobStatus::Complete
        || job
            .summary()
            .counts
            .get("invalid_locations")
            .copied()
            .unwrap_or(0)
            > 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "geographic export requires complete analysis and no invalid location claims",
        ));
    }
    job.current()?;
    let limits = job.summary().limits;
    crate::workflows::write_stream(
        path,
        limits.max_result_bytes,
        |out| {
            if kml {
                out.write_all(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><kml xmlns=\"http://www.opengis.net/kml/2.2\"><Document>")?;
            } else {
                out.write_all(b"{\"type\":\"FeatureCollection\",\"metaxtract_coverage\":")?;
                serde_json::to_writer(&mut *out, &job.public_summary())
                    .map_err(io::Error::other)?;
                out.write_all(b",\"features\":[")?;
            }
            let mut offset = 0;
            let mut first = true;
            loop {
                control.checkpoint_with_limits(limits)?;
                let page = job.page("locations", offset, 64)?;
                for value in page.items {
                    control.checkpoint_with_limits(limits)?;
                    let p: analysis::scoped::Location =
                        serde_json::from_value(value).map_err(io::Error::other)?;
                    if kml {
                        let single = analysis::geo::kml(&[p.sample], limits.record_limits())?;
                        let start = single
                            .find("<Placemark>")
                            .ok_or_else(|| io::Error::other("missing geographic placemark"))?;
                        let end = single
                            .rfind("</Document></kml>")
                            .ok_or_else(|| io::Error::other("missing geographic document end"))?;
                        out.write_all(&single.as_bytes()[start..end])?;
                    } else {
                        if !first {
                            out.write_all(b",")?;
                        }
                        first = false;
                        let single = analysis::geo::geojson(&[p.sample], limits.record_limits())?;
                        serde_json::to_writer(&mut *out, &single["features"][0])
                            .map_err(io::Error::other)?;
                    }
                }
                if let Some(next) = page.next_offset {
                    offset = next
                } else {
                    break;
                }
            }
            out.write_all(if kml { b"</Document></kml>" } else { b"]}" })?;
            Ok(())
        },
        || {
            control.checkpoint_with_limits(limits)?;
            job.current()
        },
    )
}
