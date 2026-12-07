//! One report path for GUI and CLI; content reads reuse explicit-source policy.
use crate::{
    analysis::{
        reporting::{ReportFormat, ReportOptions, ReportOutput},
        streamed_report::{self, ReportControl, ReportLimits},
    },
    analysis_jobs::{FingerprintSource, ScopePin},
    storage::{CaseWorkspace, SearchQuery, SigningIdentity},
};
use std::{
    io,
    path::{Path, PathBuf},
};
pub struct ReportRequest {
    pub pin: ScopePin,
    pub query: SearchQuery,
    pub options: ReportOptions,
    pub baseline: Option<SearchQuery>,
    pub content_source: Option<PathBuf>,
    pub limits: ReportLimits,
}
impl ReportRequest {
    pub fn new(
        case: &CaseWorkspace,
        query: SearchQuery,
        options: ReportOptions,
    ) -> io::Result<Self> {
        query.validate()?;
        Ok(Self {
            pin: ScopePin::capture(case)?,
            query,
            options,
            baseline: None,
            content_source: None,
            limits: Default::default(),
        })
    }
}
pub fn create(
    case: &CaseWorkspace,
    request: &ReportRequest,
    destination: &Path,
    format: ReportFormat,
    signer: Option<&SigningIdentity>,
    control: ReportControl,
) -> io::Result<ReportOutput> {
    request.pin.check(case)?;
    let mut source = FingerprintSource::new(request.content_source.clone(), request.limits.job);
    let mut report = streamed_report::build(
        case,
        &request.query,
        &request.options,
        request.baseline.as_ref(),
        request.content_source.is_some(),
        request.limits.clone(),
        control,
        |record, control, remaining| source.fingerprint(record, control, remaining),
    )?;
    if report.header()["case_id"].as_str() != Some(&request.pin.case_id)
        || report.header()["case_revision"].as_u64() != Some(request.pin.revision)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "report belongs to a different case revision",
        ));
    }
    request.pin.check(case)?;
    report.write(destination, format, signer)
}
