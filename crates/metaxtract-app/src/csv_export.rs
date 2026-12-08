//! Shared GUI/CLI configured CSV export and preview contracts.
use crate::{
    analysis::{
        AnalysisLimits,
        export::{self, CsvColumnConfig, CsvPreview, ExportReceipt},
        redaction::RedactionProfile,
    },
    analysis_jobs::ScopePin,
    storage::{CaseWorkspace, SearchQuery},
};
use std::{io, path::Path};
#[derive(Clone)]
pub struct CsvExportRequest {
    pub pin: ScopePin,
    pub query: SearchQuery,
    pub columns: CsvColumnConfig,
    pub redaction: Option<RedactionProfile>,
    pub limits: AnalysisLimits,
}
impl CsvExportRequest {
    pub fn new(
        case: &CaseWorkspace,
        query: SearchQuery,
        columns: CsvColumnConfig,
    ) -> io::Result<Self> {
        query.validate()?;
        columns.validate()?;
        Ok(Self {
            pin: ScopePin::capture(case)?,
            query,
            columns,
            redaction: None,
            limits: Default::default(),
        })
    }
}
pub fn create(
    case: &CaseWorkspace,
    request: &CsvExportRequest,
    destination: &Path,
) -> io::Result<ExportReceipt> {
    request.pin.check(case)?;
    export::export_configured_csv_checked(
        case,
        &request.query,
        destination,
        &request.columns,
        request.redaction.as_ref(),
        request.limits,
        || request.pin.check(case),
    )
}
pub fn preview(
    case: &CaseWorkspace,
    request: &CsvExportRequest,
    max_rows: usize,
) -> io::Result<CsvPreview> {
    request.pin.check(case)?;
    let output = export::preview_csv(
        case,
        &request.query,
        &request.columns,
        request.redaction.as_ref(),
        max_rows,
        request.limits,
    )?;
    request.pin.check(case)?;
    Ok(output)
}
pub fn read_columns(path: &Path) -> io::Result<CsvColumnConfig> {
    CsvColumnConfig::from_json(&crate::read_bytes(path, 1024 * 1024)?)
}
