//! Versioned, lossless per-record CSV cells. Values are selected only after redaction.
use super::{ExportReceipt, atomic_output, csv_cell, selected, stamp, unchanged};
use crate::{
    AnalysisLimits, LimitedWriter, invalid,
    redaction::{self, RedactionProfile},
    schema::*,
};
use metaxtract_storage::{CaseWorkspace, SearchQuery};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io::{self, Write},
    path::Path,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CsvFileField {
    Path,
    Mime,
    SizeBytes,
    Status,
    Sha256,
    DiagnosticCount,
    CreatedNs,
    ModifiedNs,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CsvColumnSource {
    File { field: CsvFileField },
    Claim { key: String },
    Raw { namespace: String, name: String },
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CsvRepresentation {
    /// Original schema variants, precision, offsets and observation IDs.
    #[default]
    TypedJson,
    /// All values as JSON strings inside the same explicit state envelope.
    TextArray,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CsvColumn {
    pub label: String,
    pub source: CsvColumnSource,
    #[serde(default)]
    pub representation: CsvRepresentation,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CsvColumnConfig {
    pub version: u32,
    pub columns: Vec<CsvColumn>,
}
impl Default for CsvColumnConfig {
    fn default() -> Self {
        Self {
            version: 1,
            columns: [
                ("path", CsvFileField::Path),
                ("mime", CsvFileField::Mime),
                ("size_bytes", CsvFileField::SizeBytes),
                ("status", CsvFileField::Status),
                ("sha256", CsvFileField::Sha256),
            ]
            .into_iter()
            .map(|(label, field)| CsvColumn {
                label: label.into(),
                source: CsvColumnSource::File { field },
                representation: Default::default(),
            })
            .collect(),
        }
    }
}
impl CsvColumnConfig {
    pub fn validate(&self) -> io::Result<()> {
        if self.version != 1 || self.columns.is_empty() || self.columns.len() > 256 {
            return Err(invalid("CSV columns require version 1 and 1..256 columns"));
        }
        let mut labels = BTreeSet::new();
        let valid = |s: &str| !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control);
        for c in &self.columns {
            if !valid(&c.label) || !labels.insert(csv_cell(&c.label)) {
                return Err(invalid("CSV column labels must be unique nonempty text"));
            }
            if let CsvColumnSource::Claim { key } = &c.source {
                CanonicalKey::parse(key.clone()).map_err(io::Error::other)?;
            }
            if let CsvColumnSource::Raw { namespace, name } = &c.source
                && (!valid(namespace) || !valid(name))
            {
                return Err(invalid("invalid raw CSV selector"));
            }
        }
        crate::encoded_size(self, 1024 * 1024)?;
        Ok(())
    }
    pub fn from_json(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > 1024 * 1024 {
            return Err(invalid("CSV column preset exceeds 1 MiB"));
        }
        let config: Self = serde_json::from_slice(bytes).map_err(io::Error::other)?;
        config.validate()?;
        Ok(config)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CsvValueState {
    Missing,
    Null,
    Present,
    Conflict,
    Unresolved,
    Redacted,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CsvValue {
    pub state: CsvValueState,
    pub values: Vec<Value>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CsvPreview {
    pub format: String,
    pub columns: CsvColumnConfig,
    pub rows: Vec<Vec<CsvValue>>,
    pub more: bool,
}

fn raw_matches(o: &MetadataObservation, namespace: &str, name: &str) -> bool {
    o.tag.namespace == namespace
        && (o.tag.name.as_deref() == Some(name)
            || matches!(&o.tag.code, TagCode::Text(t) if t == name))
}
fn cell(record: &ExtractionRecord, column: &CsvColumn, redacted: bool) -> io::Result<CsvValue> {
    let mut values = Vec::new();
    let mut state = CsvValueState::Missing;
    match &column.source {
        CsvColumnSource::File { field } => {
            let v = match field {
                CsvFileField::Path => Some(json!(record.source.path.to_string())),
                CsvFileField::Mime => record
                    .source
                    .detected_media_type
                    .as_ref()
                    .or(record.source.declared_media_type.as_ref())
                    .map(|v| json!(v)),
                // Decimal strings avoid JSON consumers silently rounding 64/128-bit integers.
                CsvFileField::SizeBytes => {
                    Some(json!({"unsigned_decimal":record.source.identity.size_bytes.to_string()}))
                }
                CsvFileField::Status => Some(json!(record.status)),
                CsvFileField::Sha256 => record
                    .digests
                    .iter()
                    .find(|d| d.algorithm == DigestAlgorithm::Sha256)
                    .map(|d| json!(crate::hex(&d.bytes))),
                CsvFileField::DiagnosticCount => Some(json!(record.diagnostics.len())),
                CsvFileField::CreatedNs => record
                    .source
                    .identity
                    .created_ns
                    .map(|v| json!({"signed_decimal":v.to_string()})),
                CsvFileField::ModifiedNs => record
                    .source
                    .identity
                    .modified_ns
                    .map(|v| json!({"signed_decimal":v.to_string()})),
            };
            if let Some(v) = v {
                values.push(v);
                state = CsvValueState::Present;
            }
        }
        CsvColumnSource::Claim { key } => {
            let mut claims: Vec<_> = record
                .claims
                .iter()
                .filter(|c| c.key.as_str() == key)
                .collect();
            claims.sort_by_key(|c| c.id);
            if !claims.is_empty() {
                state = if record.conflicts.iter().any(|c| c.key.as_str() == key)
                    || claims.iter().any(|c| {
                        c.agreement == AgreementLevel::Disputed
                            || !c.contradicting_observations.is_empty()
                    }) {
                    CsvValueState::Conflict
                } else if claims.iter().any(|c| {
                    matches!(
                        c.resolution,
                        ClaimResolution::Unresolved | ClaimResolution::Rejected
                    )
                }) {
                    CsvValueState::Unresolved
                } else if claims
                    .iter()
                    .all(|c| matches!(c.value, NormalizedValue::Null))
                {
                    CsvValueState::Null
                } else {
                    CsvValueState::Present
                };
            }
            for c in claims {
                values.push(json!({"claim_id": c.id, "value":c.value,"resolution":c.resolution}));
            }
        }
        CsvColumnSource::Raw { namespace, name } => {
            let mut observations: Vec<_> = record
                .observations
                .iter()
                .filter(|o| raw_matches(o, namespace, name))
                .collect();
            observations.sort_by_key(|o| o.id);
            if !observations.is_empty() {
                state = if observations.iter().all(|o| {
                    matches!(o.raw_value, RawValue::Null)
                        && o.interpreted_value
                            .as_ref()
                            .is_none_or(|v| matches!(v, RawValue::Null))
                }) {
                    CsvValueState::Null
                } else {
                    CsvValueState::Present
                };
            }
            for o in observations {
                values.push(json!({"observation_id":o.id,"raw":o.raw_value,"interpreted":o.interpreted_value,"unit":o.unit}));
            }
        }
    }
    if redacted {
        state = CsvValueState::Redacted;
    }
    if column.representation == CsvRepresentation::TextArray {
        values = values
            .into_iter()
            .map(|v| match v {
                Value::String(_) => Ok(v),
                _ => serde_json::to_string(&v)
                    .map(Value::String)
                    .map_err(io::Error::other),
            })
            .collect::<io::Result<_>>()?;
    }
    Ok(CsvValue { state, values })
}
/// Derive metadata first; original values never enter a configured cell.
pub fn csv_row(
    record: &ExtractionRecord,
    config: &CsvColumnConfig,
    profile: Option<&RedactionProfile>,
    ordinal: u64,
    limits: AnalysisLimits,
) -> io::Result<Vec<CsvValue>> {
    config.validate()?;
    crate::check_record(record, limits)?;
    if config.columns.len().saturating_mul(
        record
            .claims
            .len()
            .saturating_add(record.observations.len())
            .saturating_add(1),
    ) > limits.max_comparisons
    {
        return Err(invalid("CSV field selection comparison budget exceeded"));
    }
    let preview = if let Some(profile) = profile {
        let alias = profile.hide_paths.then(|| {
            EvidencePath::root(
                RelativePath::parse(format!("evidence-{ordinal}.bin")).expect("valid fixed alias"),
            )
        });
        Some(redaction::preview(record, profile, alias, limits)?)
    } else {
        None
    };
    let derived = preview.as_ref().map_or(record, |p| &p.record);
    let changed_claims: BTreeSet<_> = preview
        .iter()
        .flat_map(|p| p.removed_claims.iter().copied())
        .collect();
    let changed_observations: BTreeSet<_> = preview
        .iter()
        .flat_map(|p| {
            p.changes
                .iter()
                .map(|c| c.observation)
                .chain(p.stripped_payload_observations.iter().copied())
        })
        .collect();
    let mut row = Vec::with_capacity(config.columns.len());
    let mut remaining = limits.max_bytes;
    for column in &config.columns {
        let affected = preview.as_ref().is_some_and(|_| match &column.source {
            CsvColumnSource::File { field } => {
                let profile = profile.expect("redaction preview has profile");
                match field {
                    CsvFileField::Path => profile.hide_paths,
                    CsvFileField::Sha256 => {
                        profile.omit_digests
                            && record
                                .digests
                                .iter()
                                .any(|d| d.algorithm == DigestAlgorithm::Sha256)
                    }
                    CsvFileField::CreatedNs => {
                        profile.omit_filesystem_times && record.source.identity.created_ns.is_some()
                    }
                    CsvFileField::ModifiedNs => {
                        profile.omit_filesystem_times
                            && record.source.identity.modified_ns.is_some()
                    }
                    CsvFileField::DiagnosticCount => {
                        profile.omit_unstructured_context && !record.diagnostics.is_empty()
                    }
                    CsvFileField::Status => true,
                    _ => false,
                }
            }
            CsvColumnSource::Claim { key } => record
                .claims
                .iter()
                .any(|c| c.key.as_str() == key && changed_claims.contains(&c.id)),
            CsvColumnSource::Raw { namespace, name } => record
                .observations
                .iter()
                .any(|o| raw_matches(o, namespace, name) && changed_observations.contains(&o.id)),
        });
        let value = cell(derived, column, affected)?;
        remaining = remaining.saturating_sub(crate::encoded_size(&value, remaining)?);
        row.push(value);
    }
    Ok(row)
}
pub fn export_configured_csv(
    case: &CaseWorkspace,
    query: &SearchQuery,
    destination: impl AsRef<Path>,
    config: &CsvColumnConfig,
    profile: Option<&RedactionProfile>,
    limits: AnalysisLimits,
) -> io::Result<ExportReceipt> {
    export_configured_csv_checked(case, query, destination, config, profile, limits, || Ok(()))
}
/// Check the caller's pinned case immediately after source validation and before publication.
pub fn export_configured_csv_checked(
    case: &CaseWorkspace,
    query: &SearchQuery,
    destination: impl AsRef<Path>,
    config: &CsvColumnConfig,
    profile: Option<&RedactionProfile>,
    limits: AnalysisLimits,
    check_scope: impl Fn() -> io::Result<()>,
) -> io::Result<ExportReceipt> {
    config.validate()?;
    if let Some(p) = profile {
        p.validate()?;
    }
    let (info, anchor) = stamp(case)?;
    check_scope()?;
    let (records, bytes, sha256) = atomic_output(destination.as_ref(), |file| {
        let mut writer = LimitedWriter::new(file, limits.max_bytes);
        writer.write_all(
            config
                .columns
                .iter()
                .map(|c| csv_cell(&c.label))
                .collect::<Vec<_>>()
                .join(",")
                .as_bytes(),
        )?;
        writer.write_all(b"\r\n")?;
        let count = selected(case, query, limits, |ordinal, record| {
            let row = csv_row(&record, config, profile, ordinal, limits)?;
            for (i, cell) in row.iter().enumerate() {
                if i > 0 {
                    writer.write_all(b",")?;
                }
                writer.write_all(
                    csv_cell(&serde_json::to_string(cell).map_err(io::Error::other)?).as_bytes(),
                )?;
            }
            writer.write_all(b"\r\n")
        })?;
        writer.flush()?;
        unchanged(case, &info, &anchor)?;
        check_scope()?;
        Ok(count)
    })?;
    Ok(ExportReceipt {
        case_id: info.case_id,
        anchor,
        records,
        bytes,
        sha256,
        redacted: profile.is_some(),
        case_integrity_verified: true,
    })
}
pub fn preview_csv(
    case: &CaseWorkspace,
    query: &SearchQuery,
    config: &CsvColumnConfig,
    profile: Option<&RedactionProfile>,
    max_rows: usize,
    limits: AnalysisLimits,
) -> io::Result<CsvPreview> {
    config.validate()?;
    query.validate()?;
    if let Some(profile) = profile {
        profile.validate()?;
    }
    if !(1..=100).contains(&max_rows) || max_rows > limits.max_records {
        return Err(invalid(
            "CSV preview requires 1..100 rows within the record budget",
        ));
    }
    let (info, anchor) = stamp(case)?;
    let page = case.search_records(query, None, max_rows)?;
    let mut rows = Vec::new();
    let mut remaining = limits.max_bytes;
    for header in page.items {
        let record = case
            .record(header.id)?
            .ok_or_else(|| invalid("preview record disappeared"))?;
        let row = csv_row(&record, config, profile, rows.len() as u64 + 1, limits)?;
        remaining = remaining.saturating_sub(crate::encoded_size(&row, remaining)?);
        rows.push(row);
    }
    unchanged(case, &info, &anchor)?;
    let preview = CsvPreview {
        format: "metaxtract.csv-preview.v1".into(),
        columns: config.clone(),
        rows,
        more: page.next.is_some(),
    };
    crate::encoded_size(&preview, limits.max_bytes)?;
    Ok(preview)
}
