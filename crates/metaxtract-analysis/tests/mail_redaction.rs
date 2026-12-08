use metaxtract_analysis::{
    AnalysisLimits,
    export::{CsvColumnConfig, CsvValueState, csv_row},
    redaction::{RedactionProfile, preview},
    reporting::{ReportOptions, build_report},
};
use metaxtract_schema::*;
use metaxtract_storage::{CaseWorkspace, ScanStatus, SearchExpression, SearchQuery};
use serde_json::json;

const PRIVATE: &str = "PRIVATE_MAIL_IDENTITY@example.invalid";

fn text(value: &str) -> RawValue {
    RawValue::Text(TextValue {
        text: value.into(),
        original_encoding: Some("UTF-8".into()),
        language: None,
        encoded_bytes: Some(value.as_bytes().to_vec()),
        lossless: true,
    })
}
fn record() -> ExtractionRecord {
    ExtractionRecord::new(SourceDescriptor {
        path: EvidencePath::root(RelativePath::parse("mail.msg").unwrap()),
        kind: SourceKind::File,
        identity: FileIdentity {
            size_bytes: 1000,
            created_ns: None,
            modified_ns: None,
            stable_id: None,
        },
        declared_media_type: None,
        detected_media_type: Some("application/vnd.ms-outlook".into()),
    })
}
fn observe(
    record: &mut ExtractionRecord,
    namespace: &str,
    name: &str,
    value: &str,
) -> ObservationId {
    let id = ObservationId::new(record.observations.len() as u64);
    record.observations.push(MetadataObservation {
        id,
        tag: TagIdentity {
            namespace: namespace.into(),
            code: TagCode::Text(name.into()),
            name: Some(name.into()),
        },
        // This is the native decoded-MAPI shape: stripping encoded bytes alone
        // leaves the independently retained interpreted text available to CSV.
        raw_value: RawValue::Bytes(value.as_bytes().to_vec()),
        interpreted_value: Some(text(value)),
        unit: None,
        provenance: Provenance {
            parser: ParserDescriptor {
                id: if namespace.starts_with("email.") {
                    "email.mime"
                } else {
                    "document.ole"
                }
                .into(),
                name: "Mail privacy regression".into(),
                version: "1".into(),
                library: None,
            },
            source: record.source.path.clone(),
            stream_id: Some("mail/message0".into()),
            source_range: None,
            method: ExtractionMethod::DecodedPayload,
            sequence: id.get(),
        },
    });
    id
}
fn sender_claim(record: &mut ExtractionRecord, observation: ObservationId) {
    record.claims.push(NormalizedClaim {
        id: ClaimId::new(0),
        key: CanonicalKey::parse("email.sender").unwrap(),
        value: NormalizedValue::Text(PRIVATE.into()),
        supporting_observations: vec![observation],
        contradicting_observations: vec![],
        supporting_parsers: vec!["document.ole".into()],
        dissenting_parsers: vec![],
        confidence: Confidence::new(850, vec![ConfidenceBasis::DirectTag]).unwrap(),
        agreement: AgreementLevel::SingleParser,
        resolution: ClaimResolution::Unresolved,
    });
}
fn raw_columns(record: &ExtractionRecord) -> CsvColumnConfig {
    serde_json::from_value(json!({"version":1,"columns":record.observations.iter().map(|o|json!({"label":o.tag.name,"source":{"kind":"raw","namespace":o.tag.namespace,"name":o.tag.name}})).collect::<Vec<_>>()})).unwrap()
}

#[test]
fn msg_known_identity_duplicates_cannot_reappear_through_raw_csv_or_report() {
    let mut record = record();
    let sender = observe(
        &mut record,
        "document.ole.msg.message0.property0",
        "header.from",
        PRIVATE,
    );
    sender_claim(&mut record, sender);
    // These exact aliases and standard MAPI IDs occur together in the retained
    // real POI simple_test_msg.msg capture. They are not linked to sender_claim.
    for (index, name) in [
        "display_to",
        "display_cc",
        "display_bcc",
        "sender_display_name",
        "recipient_address",
        "smtp_address",
        "sender_smtp_address",
        "display_name",
        "transport_headers",
        "tag_0x40",
        "tag_0x42",
        "tag_0x44",
        "tag_0x65",
        "tag_0x76",
        "tag_0x78",
        "tag_0x1046",
    ]
    .iter()
    .enumerate()
    {
        observe(
            &mut record,
            &format!("document.ole.msg.message0.property{}", index + 1),
            name,
            PRIVATE,
        );
    }
    let original = serde_json::to_vec(&record).unwrap();
    let profile = RedactionProfile::privacy();
    let row = csv_row(
        &record,
        &raw_columns(&record),
        Some(&profile),
        1,
        AnalysisLimits::default(),
    )
    .unwrap();
    assert!(
        row.iter()
            .all(|cell| cell.state == CsvValueState::Redacted && cell.values.is_empty())
    );
    assert!(!serde_json::to_string(&row).unwrap().contains(PRIVATE));
    let derivative = preview(&record, &profile, None, AnalysisLimits::default()).unwrap();
    assert!(
        !serde_json::to_string(&derivative.record)
            .unwrap()
            .contains(PRIVATE)
    );
    assert_eq!(serde_json::to_vec(&record).unwrap(), original);

    let directory = tempfile::tempdir().unwrap();
    let case = CaseWorkspace::create(directory.path().join("mail.mxcase"), "Mail privacy").unwrap();
    let scan = case
        .begin_scan("synthetic-MAPI-duplicates", "test")
        .unwrap();
    case.append_records(&scan, &[record]).unwrap();
    case.finish_scan(&scan, ScanStatus::Completed).unwrap();
    let query = SearchQuery::new(scan, SearchExpression::All(vec![]));
    let mut options = ReportOptions::new("Mail privacy", "", 0);
    options.redaction = Some(profile);
    let report = build_report(
        &case,
        &query,
        &options,
        None,
        None,
        AnalysisLimits::default(),
    )
    .unwrap();
    assert!(!serde_json::to_string(&report).unwrap().contains(PRIVATE));
}

#[test]
fn mime_identity_header_context_clears_unlinked_header_text_and_addresses_only() {
    let mut record = record();
    for (namespace, header) in [
        ("email.mime.header0", "from"),
        ("email.mboxrd.message0.mime.header1", "to"),
        ("email.mime.header2", "received"),
    ] {
        observe(&mut record, namespace, "header_name", header);
        observe(&mut record, namespace, "header_text", PRIVATE);
        observe(&mut record, namespace, "angle_address_claim", PRIVATE);
    }
    observe(&mut record, "email.mime.header3", "header_name", "subject");
    observe(
        &mut record,
        "email.mime.header3",
        "header_text",
        "Kept subject",
    );
    observe(
        &mut record,
        "email.mime.body.decoded",
        "body_text",
        "Kept body",
    );
    let original = serde_json::to_vec(&record).unwrap();
    let derivative = preview(
        &record,
        &RedactionProfile::privacy(),
        None,
        AnalysisLimits::default(),
    )
    .unwrap();
    let encoded = serde_json::to_string(&derivative.record).unwrap();
    assert!(!encoded.contains(PRIVATE));
    assert!(encoded.contains("Kept subject"));
    assert!(encoded.contains("Kept body"));
    assert_eq!(serde_json::to_vec(&record).unwrap(), original);
}

#[test]
fn mail_aliases_do_not_expand_privacy_selection_in_unrelated_or_unknown_metadata() {
    let mut record = record();
    observe(
        &mut record,
        "fixture.other",
        "display_name",
        "Unrelated display",
    );
    observe(
        &mut record,
        "fixture.other",
        "transport_headers",
        "Unrelated context",
    );
    observe(
        &mut record,
        "document.ole.msg.message0.property2",
        "tag_0x8003",
        "Unknown named value",
    );
    let derivative = preview(
        &record,
        &RedactionProfile::privacy(),
        None,
        AnalysisLimits::default(),
    )
    .unwrap();
    let encoded = serde_json::to_string(&derivative.record).unwrap();
    assert!(encoded.contains("Unrelated display"));
    assert!(encoded.contains("Unrelated context"));
    assert!(encoded.contains("Unknown named value"));
}
