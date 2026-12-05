//! Internal PDF revisions reconstructed by the native parser from validated xref/Prev prefixes.
//! File timestamps and PDF date strings are never treated as an edit chronology.
use crate::{AnalysisLimits, check_record, invalid, schema::*};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ChangeKind {
    Added,
    Replaced,
    Deleted,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ObjectEvidence {
    pub object: String,
    pub xref_type: Option<u64>,
    pub offset: Option<u64>,
    pub generation: Option<u64>,
    pub object_stream: Option<u64>,
    pub object_index: Option<u64>,
    pub object_stream_offset: Option<u64>,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MetadataField {
    pub path: String,
    pub value_type: String,
    pub bytes: Vec<u8>,
    pub display_text: Option<String>,
    pub text_encoding: Option<String>,
    pub text_status: String,
    pub location: ObjectEvidence,
    pub supporting_observations: Vec<ObservationId>,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MetadataChange {
    pub kind: ChangeKind,
    pub path: String,
    pub before: Option<MetadataField>,
    pub after: Option<MetadataField>,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ObjectChange {
    pub kind: ChangeKind,
    pub object_number: u64,
    pub before: Option<ObjectEvidence>,
    pub after: ObjectEvidence,
    pub supporting_observations: Vec<ObservationId>,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SignatureRangeEvidence {
    pub signature: String,
    pub signed_covered_end: u64,
    pub byte_ranges: Vec<u64>,
    pub integrity: String,
    pub relation_to_eof: String,
    pub supporting_observations: Vec<ObservationId>,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct PdfRevision {
    /// Zero is the latest section. This is a file-structure index, not an edit time.
    pub index: u64,
    pub xref_offset: Option<u64>,
    pub eof_marker_end: Option<u64>,
    pub eof_line_end: Option<u64>,
    pub xref_kind: String,
    pub snapshot_status: String,
    pub fields: Vec<MetadataField>,
    pub changes_from_previous: Vec<MetadataChange>,
    pub object_changes: Vec<ObjectChange>,
    pub signature_ranges: Vec<SignatureRangeEvidence>,
    pub supporting_observations: Vec<ObservationId>,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct PdfRevisionReport {
    pub source: EvidencePath,
    pub chain_complete: bool,
    pub scope: String,
    pub limitations: Vec<String>,
    pub revisions: Vec<PdfRevision>,
}
fn display_text(value_type: &str, bytes: &[u8]) -> (Option<String>, Option<String>, String) {
    if value_type == "pdf_string_bytes" {
        if bytes.starts_with(&[0xfe, 0xff]) {
            if bytes.len() % 2 != 0 {
                return (
                    None,
                    Some("UTF-16BE".into()),
                    "invalid_odd_utf16_text_string".into(),
                );
            }
            let units: Vec<_> = bytes[2..]
                .chunks_exact(2)
                .map(|b| u16::from_be_bytes([b[0], b[1]]))
                .collect();
            return match String::from_utf16(&units) {
                Ok(text) => (
                    Some(text),
                    Some("UTF-16BE".into()),
                    "lossless_pdf_text_string".into(),
                ),
                Err(_) => (
                    None,
                    Some("UTF-16BE".into()),
                    "invalid_utf16_surrogate".into(),
                ),
            };
        }
        if bytes
            .iter()
            .all(|b| matches!(*b, b'\t' | b'\n' | b'\r' | 0x20..=0x7e))
        {
            return (
                Some(bytes.iter().map(|b| char::from(*b)).collect()),
                Some("PDFDocEncoding ASCII subset".into()),
                "lossless_pdf_text_string".into(),
            );
        }
        return (
            None,
            None,
            "unsupported_pdf_text_encoding_preserved_as_bytes".into(),
        );
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => (
            Some(text.into()),
            Some("UTF-8".into()),
            "valid_utf8_byte_presentation".into(),
        ),
        Err(_) => (None, None, "non_utf8_bytes_preserved".into()),
    }
}
fn raw(o: &MetadataObservation) -> &RawValue {
    o.interpreted_value.as_ref().unwrap_or(&o.raw_value)
}
fn text(v: &RawValue) -> Option<&str> {
    if let RawValue::Text(t) = v {
        t.lossless.then_some(t.text.as_str())
    } else {
        None
    }
}
fn number(v: &RawValue) -> Option<u64> {
    match v {
        RawValue::Unsigned(n) => Some(*n),
        RawValue::Signed(n) => (*n).try_into().ok(),
        _ => None,
    }
}
fn field<'a>(observations: &[&'a MetadataObservation], key: &str) -> Option<&'a RawValue> {
    let mut found = observations
        .iter()
        .filter(|o| o.tag.name.as_deref() == Some(key));
    let first = raw(found.next()?);
    found.all(|o| raw(o) == first).then_some(first)
}
fn location(observations: &[&MetadataObservation]) -> ObjectEvidence {
    let n = |key| field(observations, key).and_then(number);
    let xref_type = n("history_xref_type");
    ObjectEvidence {
        object: field(observations, "history_object")
            .and_then(text)
            .unwrap_or("unknown")
            .into(),
        xref_type,
        offset: (xref_type == Some(1))
            .then(|| n("history_object_offset"))
            .flatten(),
        generation: n("history_object_generation"),
        object_stream: n("history_object_stream"),
        object_index: n("history_object_index"),
        object_stream_offset: n("history_object_stream_offset"),
    }
}
fn ids(observations: &[&MetadataObservation]) -> Vec<ObservationId> {
    observations.iter().map(|o| o.id).collect()
}
fn grouped<'a>(
    record: &'a ExtractionRecord,
    parser: &str,
) -> BTreeMap<&'a str, Vec<&'a MetadataObservation>> {
    let mut groups = BTreeMap::new();
    for o in &record.observations {
        if o.provenance.parser.id == parser {
            groups
                .entry(o.tag.namespace.as_str())
                .or_insert_with(Vec::new)
                .push(o);
        }
    }
    groups
}
fn charge_projection(
    value: &impl serde::Serialize,
    bytes: &mut usize,
    limit: usize,
) -> io::Result<()> {
    *bytes = bytes.saturating_add(crate::encoded_size(value, limit)?);
    if *bytes > limit {
        return Err(invalid("PDF revision output byte budget exceeded"));
    }
    Ok(())
}
/// Compare adjacent complete snapshots only. Missing/partial histories never imply deletions.
pub fn assess(
    records: &[ExtractionRecord],
    limits: AnalysisLimits,
) -> io::Result<Vec<PdfRevisionReport>> {
    if records.len() > limits.max_records {
        return Err(invalid("PDF revision record budget exceeded"));
    }
    let mut reports = Vec::new();
    let mut total_bytes = 0usize;
    let mut projection_bytes = 0usize;
    let mut results = 0usize;
    let mut comparisons = 0usize;
    for record in records {
        check_record(record, limits)?;
        total_bytes = total_bytes.saturating_add(crate::encoded_size(record, limits.max_bytes)?);
        if total_bytes > limits.max_bytes {
            return Err(invalid("PDF revision byte budget exceeded"));
        }
        let groups = grouped(record, "pdf.metadata");
        let general: Vec<_> = groups
            .iter()
            .filter(|(name, _)| !name.starts_with("pdf.history."))
            .flat_map(|(_, v)| v.iter().copied())
            .collect();
        let mut revisions = BTreeMap::new();
        let mut slots = BTreeMap::<u64, BTreeMap<u64, (ObjectEvidence, Vec<ObservationId>)>>::new();
        let mut invalid_revisions = BTreeSet::new();
        for (namespace, observations) in &groups {
            let Some(rest) = namespace.strip_prefix("pdf.history.revision") else {
                continue;
            };
            let (index, suffix) = rest.split_once('.').unwrap_or((rest, ""));
            let Ok(index) = index.parse::<u64>() else {
                continue;
            };
            if index >= 32 {
                return Err(invalid("PDF revision count budget exceeded"));
            }
            let revision = revisions.entry(index).or_insert_with(|| PdfRevision {
                index,
                xref_offset: None,
                eof_marker_end: None,
                eof_line_end: None,
                xref_kind: "unknown".into(),
                snapshot_status: "unavailable".into(),
                fields: vec![],
                changes_from_previous: vec![],
                object_changes: vec![],
                signature_ranges: vec![],
                supporting_observations: vec![],
            });
            revision.supporting_observations.extend(ids(observations));
            if suffix.is_empty() {
                revision.xref_offset = field(observations, "history_xref_offset").and_then(number);
                revision.eof_marker_end = field(observations, "history_eof_end")
                    .and_then(number)
                    .filter(|n| *n > 0);
                revision.eof_line_end = field(observations, "history_eof_line_end")
                    .and_then(number)
                    .filter(|n| *n > 0);
                revision.xref_kind = field(observations, "history_xref_kind")
                    .and_then(text)
                    .unwrap_or("unknown")
                    .into();
                revision.snapshot_status = field(observations, "history_snapshot_status")
                    .and_then(text)
                    .unwrap_or("unavailable_or_conflicting")
                    .into();
            } else if suffix.starts_with("field") {
                let path = field(observations, "history_field_path").and_then(text);
                let value_type = field(observations, "history_field_type").and_then(text);
                let bytes = field(observations, "history_field_value").and_then(|v| {
                    if let RawValue::Bytes(b) = v {
                        Some(b)
                    } else {
                        None
                    }
                });
                match (path, value_type, bytes) {
                    (Some(path), Some(value_type), Some(bytes)) => {
                        let (display_text, text_encoding, text_status) =
                            display_text(value_type, bytes);
                        let metadata_field = MetadataField {
                            path: path.into(),
                            value_type: value_type.into(),
                            bytes: bytes.clone(),
                            display_text,
                            text_encoding,
                            text_status,
                            location: location(observations),
                            supporting_observations: ids(observations),
                        };
                        charge_projection(
                            &metadata_field,
                            &mut projection_bytes,
                            limits.max_bytes,
                        )?;
                        revision.fields.push(metadata_field);
                    }
                    _ => {
                        invalid_revisions.insert(index);
                    }
                }
            } else if suffix.starts_with("xref")
                && let Some(object) = field(observations, "history_xref_object").and_then(number)
            {
                let mut evidence = location(observations);
                evidence.object =
                    format!("pdf.object.{object}.{}", evidence.generation.unwrap_or(0));
                if slots
                    .entry(index)
                    .or_default()
                    .insert(object, (evidence, ids(observations)))
                    .is_some()
                {
                    invalid_revisions.insert(index);
                }
            }
            results = results.saturating_add(1);
            if results > limits.max_results {
                return Err(invalid("PDF revision result budget exceeded"));
            }
        }
        if revisions.is_empty() {
            continue;
        }
        let redacted = record
            .diagnostics
            .iter()
            .any(|d| d.code == "redaction.derivative");
        for revision in revisions.values_mut() {
            revision.fields.sort_by(|a, b| a.path.cmp(&b.path));
            if revision.fields.windows(2).any(|v| v[0].path == v[1].path)
                || invalid_revisions.contains(&revision.index)
            {
                revision.snapshot_status = "partial_duplicate_or_conflicting_fields".into();
            }
            if redacted {
                revision.snapshot_status = "partial_redacted_projection".into();
            }
            if revision.xref_offset.is_none() || revision.eof_marker_end.is_none() {
                revision.snapshot_status = "unavailable_unvalidated_revision_boundary".into();
            }
        }
        let chain_complete = field(&general, "history_chain_complete").and_then(number) == Some(1);
        let mut limitations=vec!["Revisions are xref/Prev file states; no author identity, edit time, deleted-file recovery, or semantic document truth is inferred.".into(),"Snapshot scope: Info raw values, decoded catalog XMP, EmbeddedFiles name tree and catalog AF; page-associated attachments and page content history are outside this view.".into()];
        if redacted {
            limitations.push("Redacted derivative: historical metadata is a partial projection; added/replaced/deleted metadata comparisons are suppressed.".into());
        }
        if !chain_complete {
            limitations.push("The previous-revision chain is incomplete; older unvalidated states are unavailable.".into());
        }
        let mut previous_fields: Option<(u64, BTreeMap<String, MetadataField>, bool)> = None;
        let mut cumulative_slots = BTreeMap::<u64, ObjectEvidence>::new();
        for (index, revision) in revisions.iter_mut().rev() {
            let current: BTreeMap<_, _> = revision
                .fields
                .iter()
                .cloned()
                .map(|f| (f.path.clone(), f))
                .collect();
            if let Some((older_index, older, complete)) = &previous_fields {
                if *complete && revision.snapshot_status == "complete" && *older_index == index + 1
                {
                    let paths: BTreeSet<_> = older.keys().chain(current.keys()).cloned().collect();
                    for path in paths {
                        comparisons = comparisons.saturating_add(1);
                        if comparisons > limits.max_comparisons {
                            return Err(invalid("PDF revision comparison budget exceeded"));
                        }
                        let before = older.get(&path);
                        let after = current.get(&path);
                        let kind = match (before, after) {
                            (None, Some(_)) => Some(ChangeKind::Added),
                            (Some(_), None) => Some(ChangeKind::Deleted),
                            (Some(a), Some(b))
                                if a.value_type != b.value_type || a.bytes != b.bytes =>
                            {
                                Some(ChangeKind::Replaced)
                            }
                            _ => None,
                        };
                        if let Some(kind) = kind {
                            let change = MetadataChange {
                                kind,
                                path,
                                before: before.cloned(),
                                after: after.cloned(),
                            };
                            charge_projection(&change, &mut projection_bytes, limits.max_bytes)?;
                            revision.changes_from_previous.push(change);
                        }
                    }
                } else {
                    limitations.push(format!("Revision {index} comparison suppressed because its adjacent snapshot is partial or absent."));
                }
            }
            previous_fields = Some((*index, current, revision.snapshot_status == "complete"));
            for (object, (after, support)) in slots.remove(index).unwrap_or_default() {
                let before = cumulative_slots.get(&object).cloned();
                let kind = if after.xref_type == Some(0) {
                    if before.as_ref().is_some_and(|b| b.xref_type != Some(0)) {
                        Some(ChangeKind::Deleted)
                    } else {
                        None
                    }
                } else if before.as_ref().is_none_or(|b| b.xref_type == Some(0)) {
                    Some(ChangeKind::Added)
                } else if before.as_ref() != Some(&after) {
                    Some(ChangeKind::Replaced)
                } else {
                    None
                };
                // First validated section can itself be partial; do not label its pre-existing objects as additions.
                if let Some(kind) = kind.filter(|_| chain_complete) {
                    revision.object_changes.push(ObjectChange {
                        kind,
                        object_number: object,
                        before,
                        after: after.clone(),
                        supporting_observations: support,
                    });
                }
                cumulative_slots.insert(object, after);
            }
        }
        let oldest = *revisions.keys().next_back().unwrap();
        if let Some(first) = revisions.get_mut(&oldest) {
            first.object_changes.clear();
        }
        let signatures = grouped(record, "pdf.security");
        for revision in revisions.values_mut() {
            for (signature, observations) in &signatures {
                comparisons = comparisons.saturating_add(1);
                if comparisons > limits.max_comparisons {
                    return Err(invalid("PDF revision comparison budget exceeded"));
                }
                if !signature.starts_with("pdf.signature")
                    || field(observations, "byte_range_valid").and_then(number) != Some(1)
                {
                    continue;
                }
                let Some(end) = field(observations, "signed_covered_end").and_then(number) else {
                    continue;
                };
                let count = field(observations, "byte_range_items")
                    .and_then(number)
                    .unwrap_or(0);
                if count > 1024 {
                    continue;
                }
                let ranges: Option<Vec<_>> = (0..count)
                    .map(|i| field(observations, &format!("byte_range.{i}")).and_then(number))
                    .collect();
                let Some(byte_ranges) = ranges else { continue };
                let relation = match revision.eof_marker_end {
                    Some(_) if revision.eof_line_end == Some(end) => "ends_at_revision_eof_line",
                    Some(eof) if end == eof => "ends_at_revision_eof_marker",
                    Some(eof) if end > eof => "ends_after_revision_eof_marker",
                    Some(_) => "ends_before_revision_eof_marker",
                    None => "revision_boundary_unavailable",
                };
                revision.signature_ranges.push(SignatureRangeEvidence {
                    signature: (*signature).into(),
                    signed_covered_end: end,
                    byte_ranges,
                    integrity: field(observations, "cms_integrity")
                        .and_then(text)
                        .unwrap_or("unverified")
                        .into(),
                    relation_to_eof: relation.into(),
                    supporting_observations: ids(observations),
                });
            }
        }
        reports.push(PdfRevisionReport {
            source: record.source.path.clone(),
            chain_complete,
            scope: field(&general, "history_scope")
                .and_then(text)
                .unwrap_or("bounded native PDF revision snapshots")
                .into(),
            limitations,
            revisions: revisions.into_values().collect(),
        });
    }
    reports.sort_by_cached_key(|r| r.source.to_string());
    crate::encoded_size(&reports, limits.max_bytes)?;
    Ok(reports)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn t(value: &str) -> RawValue {
        RawValue::Text(TextValue {
            text: value.into(),
            original_encoding: None,
            language: None,
            encoded_bytes: None,
            lossless: true,
        })
    }
    fn record() -> ExtractionRecord {
        ExtractionRecord::new(SourceDescriptor {
            path: EvidencePath::root(RelativePath::parse("revision.pdf").unwrap()),
            kind: SourceKind::File,
            identity: FileIdentity {
                size_bytes: 1000,
                modified_ns: None,
                created_ns: None,
                stable_id: None,
            },
            declared_media_type: None,
            detected_media_type: Some("application/pdf".into()),
        })
    }
    fn add(record: &mut ExtractionRecord, namespace: &str, key: &str, value: RawValue) {
        let id = ObservationId::new(record.observations.len() as u64);
        record.observations.push(MetadataObservation {
            id,
            tag: TagIdentity {
                namespace: namespace.into(),
                code: TagCode::Text(key.into()),
                name: Some(key.into()),
            },
            raw_value: value,
            interpreted_value: None,
            unit: None,
            provenance: Provenance {
                parser: ParserDescriptor {
                    id: "pdf.metadata".into(),
                    name: "test".into(),
                    version: "fixture".into(),
                    library: None,
                },
                source: record.source.path.clone(),
                stream_id: Some(namespace.into()),
                source_range: None,
                method: ExtractionMethod::NativeLibrary,
                sequence: id.get(),
            },
        });
    }
    fn snapshot(record: &mut ExtractionRecord, index: u64, status: &str) {
        let ns = format!("pdf.history.revision{index}");
        for (key, value) in [
            ("history_xref_offset", RawValue::Unsigned(900 - index * 400)),
            ("history_eof_end", RawValue::Unsigned(1000 - index * 400)),
            ("history_snapshot_status", t(status)),
            ("history_xref_kind", t("table")),
        ] {
            add(record, &ns, key, value);
        }
    }
    fn entry(record: &mut ExtractionRecord, index: u64, n: u64, path: &str, bytes: &[u8]) {
        let ns = format!("pdf.history.revision{index}.field{n}");
        for (key, value) in [
            ("history_field_path", t(path)),
            ("history_field_type", t("pdf_string_bytes")),
            ("history_field_value", RawValue::Bytes(bytes.to_vec())),
            ("history_object", t("pdf.object.4.0")),
            ("history_xref_type", RawValue::Unsigned(1)),
            (
                "history_object_offset",
                RawValue::Unsigned(100 + index * 100),
            ),
        ] {
            add(record, &ns, key, value);
        }
    }
    fn fixture() -> ExtractionRecord {
        let mut r = record();
        add(
            &mut r,
            "pdf.container",
            "history_chain_complete",
            RawValue::Unsigned(1),
        );
        snapshot(&mut r, 1, "complete");
        snapshot(&mut r, 0, "complete");
        entry(&mut r, 1, 0, "info/Title", b"Before");
        entry(&mut r, 0, 0, "info/Title", b"After");
        entry(&mut r, 1, 1, "info/Removed", b"old");
        entry(&mut r, 0, 1, "info/Added", b"new");
        entry(&mut r, 1, 2, "info/Same", b"same");
        entry(&mut r, 0, 2, "info/Same", b"same");
        r
    }
    #[test]
    fn comparisons_are_field_values_with_before_after_object_evidence() {
        let r = fixture();
        let bytes = serde_json::to_vec(&r).unwrap();
        let reports = assess(std::slice::from_ref(&r), Default::default()).unwrap();
        let report = &reports[0];
        assert!(report.chain_complete);
        let revision = &report.revisions[0];
        let changes = &revision.changes_from_previous;
        assert_eq!(changes.len(), 3);
        assert_eq!(
            (changes[0].path.as_str(), &changes[0].kind),
            ("info/Added", &ChangeKind::Added)
        );
        assert_eq!(changes[1].kind, ChangeKind::Deleted);
        assert_eq!(changes[2].kind, ChangeKind::Replaced);
        assert_eq!(changes[2].before.as_ref().unwrap().bytes, b"Before");
        assert_eq!(changes[2].after.as_ref().unwrap().bytes, b"After");
        assert_eq!(
            changes[2].before.as_ref().unwrap().location.offset,
            Some(200)
        );
        assert_eq!(
            changes[2].after.as_ref().unwrap().location.offset,
            Some(100)
        );
        assert!(
            !changes[2]
                .before
                .as_ref()
                .unwrap()
                .supporting_observations
                .is_empty()
        );
        assert_eq!(bytes, serde_json::to_vec(&r).unwrap());
    }
    #[test]
    fn valid_utf16_korean_display_is_lossless_and_corrupt_surrogates_are_bytes_only() {
        let mut r = record();
        snapshot(&mut r, 0, "complete");
        entry(
            &mut r,
            0,
            0,
            "info/Title",
            &[0xfe, 0xff, 0xd5, 0x5c, 0xae, 0x00],
        );
        entry(&mut r, 0, 1, "info/Bad", &[0xfe, 0xff, 0xd8, 0x00]);
        entry(&mut r, 0, 2, "info/Unknown", &[0x81, 0x82]);
        let reports = assess(&[r], Default::default()).unwrap();
        let fields = &reports[0].revisions[0].fields;
        assert_eq!(fields[1].display_text.as_deref(), Some("한글"));
        assert_eq!(fields[1].text_status, "lossless_pdf_text_string");
        assert_eq!(fields[0].display_text, None);
        assert_eq!(fields[0].text_status, "invalid_utf16_surrogate");
        assert_eq!(fields[2].display_text, None);
    }
    #[test]
    fn partial_or_missing_snapshots_never_imply_deletion() {
        let mut r = fixture();
        for o in &mut r.observations {
            if o.tag.namespace == "pdf.history.revision0"
                && o.tag.name.as_deref() == Some("history_snapshot_status")
            {
                o.raw_value = t("partial_library_warning");
            }
        }
        let report = assess(&[r], Default::default()).unwrap().remove(0);
        assert!(report.revisions[0].changes_from_previous.is_empty());
        assert!(report.limitations.iter().any(|s| s.contains("suppressed")));
    }
    #[test]
    fn privacy_derivative_preserves_chain_status_and_suppresses_metadata_changes() {
        let mut r = fixture();
        r.diagnostics.push(Diagnostic {
            code: "redaction.derivative".into(),
            severity: DiagnosticSeverity::Information,
            stage: DiagnosticStage::Parse,
            message: "redacted".into(),
            parser: None,
            source: r.source.path.clone(),
            source_range: None,
            related_observations: vec![],
            recoverable: true,
        });
        let report = assess(&[r], Default::default()).unwrap().remove(0);
        assert!(report.chain_complete);
        assert!(
            report
                .revisions
                .iter()
                .all(|r| r.snapshot_status == "partial_redacted_projection"
                    && r.changes_from_previous.is_empty())
        );
        assert!(
            report
                .limitations
                .iter()
                .any(|s| s.contains("Redacted derivative"))
        );
    }
    #[test]
    fn duplicate_or_conflicting_fields_cannot_claim_complete_snapshot() {
        let mut r = fixture();
        entry(&mut r, 0, 3, "info/Title", b"conflict");
        let report = assess(&[r], Default::default()).unwrap().remove(0);
        assert_eq!(
            report.revisions[0].snapshot_status,
            "partial_duplicate_or_conflicting_fields"
        );
        assert!(report.revisions[0].changes_from_previous.is_empty());
    }
    #[test]
    fn removed_encoded_payload_is_partial_and_does_not_infer_deletion() {
        let mut r = fixture();
        for o in &mut r.observations {
            if o.tag.name.as_deref() == Some("history_field_value") {
                o.raw_value = t("removed encoded payload");
            }
        }
        let report = assess(&[r], Default::default()).unwrap().remove(0);
        assert!(report.revisions.iter().all(
            |r| r.snapshot_status.starts_with("partial") && r.changes_from_previous.is_empty()
        ));
    }
    #[test]
    fn byte_range_relation_retains_integrity_scope_without_upgrading_signature() {
        let mut r = fixture();
        for (key, value) in [
            ("byte_range_valid", RawValue::Unsigned(1)),
            ("byte_range_items", RawValue::Unsigned(4)),
            ("byte_range.0", RawValue::Unsigned(0)),
            ("byte_range.1", RawValue::Unsigned(100)),
            ("byte_range.2", RawValue::Unsigned(200)),
            ("byte_range.3", RawValue::Unsigned(400)),
            ("signed_covered_end", RawValue::Unsigned(600)),
            ("cms_integrity", t("invalid")),
        ] {
            add(&mut r, "pdf.signature0", key, value);
            r.observations.last_mut().unwrap().provenance.parser.id = "pdf.security".into();
        }
        let report = assess(&[r], Default::default()).unwrap().remove(0);
        let range = &report.revisions[1].signature_ranges[0];
        assert_eq!(range.relation_to_eof, "ends_at_revision_eof_marker");
        assert_eq!(range.integrity, "invalid");
        assert_eq!(range.byte_ranges, [0, 100, 200, 400]);
    }
    #[test]
    fn analysis_comparison_byte_result_and_record_budgets_are_enforced() {
        let r = fixture();
        for limits in [
            AnalysisLimits {
                max_records: 0,
                ..Default::default()
            },
            AnalysisLimits {
                max_results: 1,
                ..Default::default()
            },
            AnalysisLimits {
                max_comparisons: 0,
                ..Default::default()
            },
            AnalysisLimits {
                max_bytes: 1,
                ..Default::default()
            },
        ] {
            assert!(assess(std::slice::from_ref(&r), limits).is_err());
        }
    }
}
