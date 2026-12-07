use metaxtract_analysis::{self as analysis, AnalysisLimits, reporting::*};
use metaxtract_schema::*;
use metaxtract_storage::{
    CaseWorkspace, ScanStatus, SearchExpression, SearchField, SearchOperator, SearchPredicate,
    SearchQuery,
};

fn text(value: &str) -> RawValue {
    RawValue::Text(TextValue {
        text: value.into(),
        original_encoding: Some("UTF-8".into()),
        language: None,
        encoded_bytes: None,
        lossless: true,
    })
}
fn observe(
    record: &mut ExtractionRecord,
    parser: &str,
    namespace: &str,
    key: &str,
    value: RawValue,
) {
    let id = record.observations.len() as u64;
    record.observations.push(MetadataObservation {
        id: ObservationId::new(id),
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
                id: parser.into(),
                name: parser.into(),
                version: "fixture".into(),
                library: None,
            },
            source: record.source.path.clone(),
            stream_id: None,
            source_range: None,
            method: ExtractionMethod::Direct,
            sequence: id,
        },
    });
}
fn evidence() -> ExtractionRecord {
    let mut record = ExtractionRecord::new(SourceDescriptor {
        path: EvidencePath::root(RelativePath::parse("private/alice.pdf").unwrap()),
        kind: SourceKind::File,
        identity: FileIdentity {
            size_bytes: 1000,
            modified_ns: None,
            created_ns: None,
            stable_id: None,
        },
        declared_media_type: None,
        detected_media_type: Some("application/pdf".into()),
    });
    observe(
        &mut record,
        "c2pa.manifest",
        "c2pa.store0.box0",
        "box_type",
        text("jumb"),
    );
    for (key, value) in [
        ("manifest_label", "fixture-manifest"),
        ("active", "true"),
        ("signature_integrity", "valid_for_supported_cose_profile"),
        ("assertion_integrity", "valid_for_supported_assertions"),
        ("content_binding", "invalid_asset_hash"),
        ("certificate_trust", "untrusted_no_explicit_policy"),
        ("ingredient_integrity", "unverified"),
        ("provenance_integrity", "unverified"),
        (
            "signer_certificate_sha256",
            "PRIVATE_CERTIFICATE_FINGERPRINT",
        ),
    ] {
        observe(
            &mut record,
            "c2pa.manifest",
            "c2pa.verification.0",
            key,
            text(value),
        );
    }
    for (key, value) in [
        ("cms_integrity", "valid_for_signed_revision"),
        ("certificate_trust", "untrusted_or_invalid_chain"),
        ("signer_subject", "PRIVATE_CERTIFICATE_SUBJECT"),
    ] {
        observe(
            &mut record,
            "pdf.security",
            "pdf.signature0",
            key,
            text(value),
        );
    }
    for (key, value) in [
        ("byte_range_valid", 1),
        ("byte_range_items", 4),
        ("byte_range.0", 0),
        ("byte_range.1", 10),
        ("byte_range.2", 20),
        ("byte_range.3", 492),
        ("signed_covered_end", 512),
        ("unsigned_tail_bytes", 488),
        ("covered_end_is_current_eof", 0),
    ] {
        observe(
            &mut record,
            "pdf.security",
            "pdf.signature0",
            key,
            RawValue::Unsigned(value),
        );
    }
    observe(
        &mut record,
        "pdf.metadata",
        "pdf.container",
        "history_chain_complete",
        RawValue::Unsigned(1),
    );
    for (revision, eof) in [(0, 1000), (1, 512)] {
        let namespace = format!("pdf.history.revision{revision}");
        observe(
            &mut record,
            "pdf.metadata",
            &namespace,
            "history_xref_offset",
            RawValue::Unsigned(eof - 40),
        );
        observe(
            &mut record,
            "pdf.metadata",
            &namespace,
            "history_eof_end",
            RawValue::Unsigned(eof),
        );
        observe(
            &mut record,
            "pdf.metadata",
            &namespace,
            "history_snapshot_status",
            text("complete"),
        );
        let field = format!("{namespace}.field0");
        observe(
            &mut record,
            "pdf.metadata",
            &field,
            "history_field_path",
            text("info/Author"),
        );
        observe(
            &mut record,
            "pdf.metadata",
            &field,
            "history_field_type",
            text("string"),
        );
        observe(
            &mut record,
            "pdf.metadata",
            &field,
            "history_field_value",
            RawValue::Bytes(format!("PRIVATE_HISTORICAL_AUTHOR_{revision}").into_bytes()),
        );
    }
    record
}
#[test]
fn dedicated_summary_keeps_independent_states_and_exact_revision_evidence() {
    let record = evidence();
    let limits = AnalysisLimits::default();
    let summary = analysis::advanced_verification::assess(&record, 1, None, limits).unwrap();
    assert_eq!(
        summary.c2pa[0].signature_integrity,
        analysis::c2pa::extract(std::slice::from_ref(&record), limits).unwrap()[0]
            .signature_integrity
    );
    assert_eq!(summary.c2pa[0].content_binding, "invalid_asset_hash");
    assert!(summary.c2pa[0].certificate_trust.starts_with("untrusted"));
    assert_eq!(summary.pdf_signatures[0].applied_revision, Some(1));
    assert_eq!(
        summary.pdf_signatures[0].changes_after_signed_range,
        Some(true)
    );
    assert!(!summary.pdf_signatures[0].assessment.covers_current_file);
    let mut conflicting = record;
    observe(
        &mut conflicting,
        "c2pa.manifest",
        "c2pa.verification.0",
        "signature_integrity",
        text("invalid_signature"),
    );
    let summary = analysis::advanced_verification::assess(&conflicting, 1, None, limits).unwrap();
    assert_eq!(summary.c2pa[0].signature_integrity, "unverified");
}
#[test]
fn historical_namespace_and_conflicting_paths_cannot_bypass_redaction() {
    let mut record = evidence();
    observe(
        &mut record,
        "pdf.metadata",
        "pdf.history.revision0.field0",
        "history_field_path",
        text("info/Title"),
    );
    let mut profile = analysis::redaction::RedactionProfile::privacy();
    profile.strip_encoded_payloads = false;
    let projected =
        analysis::redaction::preview(&record, &profile, None, AnalysisLimits::default()).unwrap();
    assert!(
        !serde_json::to_string(&projected.record)
            .unwrap()
            .contains("PRIVATE_HISTORICAL_AUTHOR")
    );
    assert!(
        !projected
            .record
            .observations
            .iter()
            .any(|o| o.tag.namespace == "pdf.history.revision0.field0")
    );
    profile.rules = vec![analysis::redaction::RedactionRule {
        selector: analysis::redaction::Selector::RawNamespacePrefix("pdf.info".into()),
        action: analysis::redaction::RedactionAction::Remove,
    }];
    let projected =
        analysis::redaction::preview(&record, &profile, None, AnalysisLimits::default()).unwrap();
    assert!(
        !projected
            .record
            .observations
            .iter()
            .any(|o| o.tag.namespace.contains(".field"))
    );
}
#[test]
fn html_json_use_filtered_redacted_evidence_without_reintroducing_history_or_identity() {
    let directory = tempfile::tempdir().unwrap();
    let case =
        CaseWorkspace::create(directory.path().join("report.mxcase"), "Report fixture").unwrap();
    let scan = case
        .begin_scan("PRIVATE_SOURCE_ROOT", "report regression")
        .unwrap();
    let id = case.append_record(&scan, &evidence()).unwrap();
    let mut excluded = evidence();
    excluded.source.path = EvidencePath::root(RelativePath::parse("excluded.pdf").unwrap());
    for o in &mut excluded.observations {
        o.provenance.source = excluded.source.path.clone();
    }
    observe(
        &mut excluded,
        "fixture",
        "excluded",
        "unselected",
        text("UNSELECTED_EVIDENCE"),
    );
    case.append_record(&scan, &excluded).unwrap();
    case.finish_scan(&scan, ScanStatus::Completed).unwrap();
    let query = SearchQuery::new(
        &scan,
        SearchExpression::Predicate(SearchPredicate {
            field: SearchField::RecordId,
            operator: SearchOperator::Equal,
            value: id.to_string(),
        }),
    );
    let mut options = ReportOptions::new("Report", "Analyst", 1);
    let mut privacy = analysis::redaction::RedactionProfile::privacy();
    privacy.hide_paths = true;
    privacy.omit_digests = true;
    options.redaction = Some(privacy);
    let limits = AnalysisLimits::default();
    let report = build_report(&case, &query, &options, None, None, limits).unwrap();
    assert_eq!(report.coverage.selected_records, 1);
    assert_eq!(report.coverage.excluded_records, 1);
    assert!(report.advanced_verification[0].redaction_applied);
    assert_eq!(
        report.advanced_verification[0].c2pa[0].content_binding,
        "invalid_asset_hash"
    );
    for language in [
        ReportLanguage::English,
        ReportLanguage::Korean,
        ReportLanguage::Bilingual,
    ] {
        let mut localized = report.clone();
        localized.language = language;
        for format in [ReportFormat::Html, ReportFormat::Json] {
            let output = directory
                .path()
                .join(format!("{language:?}-{format:?}.txt"));
            write_report(&localized, &output, format, None, limits).unwrap();
            let output = std::fs::read_to_string(output).unwrap();
            for withheld in [
                "PRIVATE_HISTORICAL_AUTHOR",
                "PRIVATE_CERTIFICATE_SUBJECT",
                "PRIVATE_CERTIFICATE_FINGERPRINT",
                "private/alice.pdf",
                "PRIVATE_SOURCE_ROOT",
                "UNSELECTED_EVIDENCE",
            ] {
                assert!(
                    !output.contains(withheld),
                    "redaction/filter bypass in report: {withheld}"
                );
            }
            assert!(output.contains("invalid_asset_hash"));
            assert!(output.contains("valid_for_supported_cose_profile"));
        }
    }
}

#[test]
fn streamed_reports_preserve_advanced_privacy_states_and_existing_signed_receipts() {
    use analysis::streamed_report::{self, ReportControl};
    let directory = tempfile::tempdir().unwrap();
    let case = CaseWorkspace::create(
        directory.path().join("stream.mxcase"),
        "Streaming advanced regression",
    )
    .unwrap();
    let scan = case.begin_scan("PRIVATE_SOURCE_ROOT", "tests").unwrap();
    let id = case.append_record(&scan, &evidence()).unwrap();
    case.finish_scan(&scan, ScanStatus::Completed).unwrap();
    let query = SearchQuery::new(&scan, SearchExpression::All(vec![]));
    let mut options = ReportOptions::new("Report <script>unsafe</script>", "Analyst", 1);
    let mut profile = analysis::redaction::RedactionProfile::privacy();
    profile.hide_paths = true;
    profile.omit_digests = true;
    options.redaction = Some(profile);
    options.expected_anchor = Some(case.audit_head().unwrap());
    let signer = metaxtract_storage::SigningIdentity::generate("Test signer").unwrap();
    let pem = signer.public_pem().unwrap();
    for language in [
        ReportLanguage::English,
        ReportLanguage::Korean,
        ReportLanguage::Bilingual,
    ] {
        options.language = language;
        let mut report = streamed_report::build(
            &case,
            &query,
            &options,
            None,
            false,
            Default::default(),
            ReportControl::new(),
            |_, _, _| Ok(None),
        )
        .unwrap();
        assert_eq!(report.header()["status"], "Complete");
        assert_eq!(
            report.header()["coverage"]["analyses"]["content_similar"]["status"],
            "NotRun"
        );
        for format in [ReportFormat::Json, ReportFormat::Html] {
            let output = directory
                .path()
                .join(format!("stream-{language:?}-{format:?}.txt"));
            let receipt = report.write(&output, format, Some(&signer)).unwrap();
            assert_eq!(
                verify_report(
                    std::fs::File::open(&output).unwrap(),
                    &receipt,
                    &pem,
                    Default::default()
                )
                .unwrap(),
                signer.fingerprint()
            );
            let data = std::fs::read_to_string(&output).unwrap();
            for withheld in [
                "PRIVATE_HISTORICAL_AUTHOR",
                "PRIVATE_CERTIFICATE_SUBJECT",
                "PRIVATE_CERTIFICATE_FINGERPRINT",
                "private/alice.pdf",
                "PRIVATE_SOURCE_ROOT",
            ] {
                assert!(
                    !data.contains(withheld),
                    "streamed privacy bypass: {withheld}"
                );
            }
            assert!(data.contains("invalid_asset_hash"));
            assert!(data.contains("valid_for_supported_cose_profile"));
            if matches!(format, ReportFormat::Json) {
                let json: serde_json::Value = serde_json::from_str(&data).unwrap();
                assert_eq!(json["records"][0]["case_record_id"], id);
                assert_eq!(json["format"], "metaxtract-investigation-report-v2");
                assert_eq!(json["advanced_verification"][0]["redaction_applied"], true);
            } else {
                assert!(!data.contains("<script>unsafe</script>"));
                assert!(data.contains("&lt;script&gt;unsafe&lt;/script&gt;"));
                assert!(data.contains("href=\"#record-1\""));
            }
        }
        let paths = report.temporary_paths();
        drop(report);
        assert!(paths.iter().all(|p| !p.exists()));
    }
}

#[test]
fn streamed_output_cancel_limits_case_changes_and_collisions_do_not_publish_files() {
    use analysis::streamed_report::{self, ReportControl, ReportLimits};
    let dir = tempfile::tempdir().unwrap();
    let case =
        CaseWorkspace::create(dir.path().join("case.mxcase"), "Atomic streamed report").unwrap();
    let scan = case.begin_scan("synthetic", "tests").unwrap();
    case.append_record(&scan, &evidence()).unwrap();
    case.finish_scan(&scan, ScanStatus::Completed).unwrap();
    let q = SearchQuery::new(scan, SearchExpression::All(vec![]));
    let options = ReportOptions::new("Report", "Analyst", 1);
    let control = ReportControl::new();
    let mut report = streamed_report::build(
        &case,
        &q,
        &options,
        None,
        false,
        Default::default(),
        control.clone(),
        |_, _, _| Ok(None),
    )
    .unwrap();
    control.cancel();
    let output = dir.path().join("cancel.json");
    assert!(report.write(&output, ReportFormat::Json, None).is_err());
    assert!(!output.exists());
    drop(report);
    let mut report = streamed_report::build(
        &case,
        &q,
        &options,
        None,
        false,
        ReportLimits {
            max_output_bytes: 10,
            ..Default::default()
        },
        ReportControl::new(),
        |_, _, _| Ok(None),
    )
    .unwrap();
    let output = dir.path().join("limited.json");
    assert!(report.write(&output, ReportFormat::Json, None).is_err());
    assert!(!output.exists());
    drop(report);
    let mut report = streamed_report::build(
        &case,
        &q,
        &options,
        None,
        false,
        Default::default(),
        ReportControl::new(),
        |_, _, _| Ok(None),
    )
    .unwrap();
    let existing = dir.path().join("existing.json");
    std::fs::write(&existing, b"original").unwrap();
    assert!(report.write(&existing, ReportFormat::Json, None).is_err());
    assert_eq!(std::fs::read(&existing).unwrap(), b"original");
    case.begin_scan("new revision", "test").unwrap();
    let output = dir.path().join("stale.json");
    assert!(report.write(&output, ReportFormat::Json, None).is_err());
    assert!(!output.exists());
}
