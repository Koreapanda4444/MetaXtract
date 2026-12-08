use metaxtract_analysis::{AnalysisLimits, export::*, redaction::*};
use metaxtract_schema::*;
use metaxtract_storage::{CaseWorkspace, ScanStatus, SearchExpression, SearchQuery};
use serde_json::{Value, json};

fn record(path: &str) -> ExtractionRecord {
    ExtractionRecord::new(SourceDescriptor {
        path: EvidencePath::root(RelativePath::parse(path).unwrap()),
        kind: SourceKind::File,
        identity: FileIdentity {
            size_bytes: u64::MAX,
            created_ns: Some(i128::MAX),
            modified_ns: None,
            stable_id: None,
        },
        declared_media_type: None,
        detected_media_type: Some("image/jpeg".into()),
    })
}
fn observation(r: &mut ExtractionRecord, name: &str, value: RawValue) -> ObservationId {
    let id = ObservationId::new(r.observations.len() as u64 + 1);
    r.observations.push(MetadataObservation {
        id,
        tag: TagIdentity {
            namespace: "fixture".into(),
            name: Some(name.into()),
            code: TagCode::Text(name.into()),
        },
        raw_value: value,
        interpreted_value: None,
        unit: None,
        provenance: Provenance {
            parser: ParserDescriptor {
                id: "fixture".into(),
                name: "Synthetic CSV fixture".into(),
                version: "1".into(),
                library: None,
            },
            source: r.source.path.clone(),
            stream_id: None,
            source_range: None,
            method: ExtractionMethod::Direct,
            sequence: id.get(),
        },
    });
    id
}
fn claim(
    r: &mut ExtractionRecord,
    id: ObservationId,
    value: NormalizedValue,
    resolution: ClaimResolution,
) {
    r.claims.push(NormalizedClaim {
        id: ClaimId::new(r.claims.len() as u64 + 1),
        key: CanonicalKey::parse("camera.owner").unwrap(),
        value,
        supporting_observations: vec![id],
        contradicting_observations: vec![],
        supporting_parsers: vec!["fixture".into()],
        dissenting_parsers: vec![],
        confidence: Confidence::new(1000, vec![ConfidenceBasis::DirectTag]).unwrap(),
        agreement: AgreementLevel::SingleParser,
        resolution,
    });
}
fn config() -> CsvColumnConfig {
    CsvColumnConfig::from_json(
        br#"{"version":1,"columns":[
        {"label":"size","source":{"kind":"file","field":"size_bytes"}},
        {"label":"owner","source":{"kind":"claim","key":"camera.owner"}},
        {"label":"raw owner","source":{"kind":"raw","namespace":"fixture","name":"owner"}},
        {"label":"null","source":{"kind":"raw","namespace":"fixture","name":"nullable"}},
        {"label":"missing","source":{"kind":"raw","namespace":"fixture","name":"absent"}}
    ]}"#,
    )
    .unwrap()
}
#[test]
fn typed_states_preserve_multiple_values_null_and_integer_boundaries() {
    let mut r = record("촬영.jpg");
    let a = observation(
        &mut r,
        "owner",
        RawValue::Text(TextValue {
            text: "=HYPERLINK(\"x\"),\n한글".into(),
            original_encoding: Some("UTF-8".into()),
            language: None,
            encoded_bytes: None,
            lossless: true,
        }),
    );
    let b = observation(&mut r, "owner", RawValue::Unsigned(u64::MAX));
    observation(&mut r, "nullable", RawValue::Null);
    claim(
        &mut r,
        a,
        NormalizedValue::Text("first".into()),
        ClaimResolution::Accepted,
    );
    claim(
        &mut r,
        b,
        NormalizedValue::Unsigned(u64::MAX),
        ClaimResolution::Unresolved,
    );
    let row = csv_row(&r, &config(), None, 1, Default::default()).unwrap();
    assert_eq!(
        row[0].values[0],
        json!({"unsigned_decimal":u64::MAX.to_string()})
    );
    assert_eq!(row[1].state, CsvValueState::Unresolved);
    assert_eq!(row[1].values.len(), 2);
    assert_eq!(row[2].values.len(), 2);
    assert_eq!(row[2].values[1]["raw"]["Unsigned"].as_u64(), Some(u64::MAX));
    assert_eq!(row[3].state, CsvValueState::Null);
    assert_eq!(row[4].state, CsvValueState::Missing);
    r.conflicts.push(ClaimConflict {
        key: CanonicalKey::parse("camera.owner").unwrap(),
        alternatives: r.claims.iter().map(|c| c.id).collect(),
        reason: "test".into(),
    });
    assert_eq!(
        csv_row(&r, &config(), None, 1, Default::default()).unwrap()[1].state,
        CsvValueState::Conflict
    );
}
#[test]
fn redaction_occurs_before_raw_and_normalized_selection() {
    let mut r = record("private/photo.jpg");
    let id = observation(
        &mut r,
        "owner",
        RawValue::Text(TextValue {
            text: "PRIVATE_VALUE".into(),
            original_encoding: None,
            language: None,
            encoded_bytes: None,
            lossless: true,
        }),
    );
    claim(
        &mut r,
        id,
        NormalizedValue::Text("PRIVATE_VALUE".into()),
        ClaimResolution::Accepted,
    );
    let mut profile = RedactionProfile::privacy();
    profile.hide_paths = true;
    let row = csv_row(&r, &config(), Some(&profile), 1, Default::default()).unwrap();
    assert_eq!(row[1].state, CsvValueState::Redacted);
    assert_eq!(row[2].state, CsvValueState::Redacted);
    assert_eq!(row[4].state, CsvValueState::Missing);
    assert!(
        !serde_json::to_string(&row)
            .unwrap()
            .contains("PRIVATE_VALUE")
    );
    assert_eq!(r.claims.len(), 1);
}
fn parse_csv(bytes: &[u8]) -> Vec<Vec<String>> {
    // Test-only parser handles doubled quotes and quoted embedded CR/LF.
    let text = std::str::from_utf8(bytes).unwrap();
    let mut rows = vec![];
    let mut row = vec![];
    let mut cell = String::new();
    let mut quoted = false;
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '"' if quoted && it.peek() == Some(&'"') => {
                cell.push('"');
                it.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => row.push(std::mem::take(&mut cell)),
            '\r' if !quoted && it.peek() == Some(&'\n') => {
                it.next();
                row.push(std::mem::take(&mut cell));
                rows.push(std::mem::take(&mut row));
            }
            _ => cell.push(c),
        }
    }
    assert!(!quoted);
    assert!(cell.is_empty());
    assert!(row.is_empty());
    rows
}
#[test]
fn exports_all_pages_and_matches_preview_without_clobbering() {
    let dir = tempfile::tempdir().unwrap();
    let case = CaseWorkspace::create(dir.path().join("csv.mxcase"), "CSV integration").unwrap();
    let scan = case.begin_scan("csv-synthetic-fixtures", "tests").unwrap();
    let mut records = vec![];
    for i in 0..267 {
        let mut r = record(&format!("file-{i:04}.jpg"));
        observation(
            &mut r,
            "owner",
            RawValue::Text(TextValue {
                text: format!("+SUM(1,2),\"한글\"\n{i}"),
                original_encoding: None,
                language: None,
                encoded_bytes: None,
                lossless: true,
            }),
        );
        records.push(r);
    }
    case.append_records(&scan, &records).unwrap();
    case.finish_scan(&scan, ScanStatus::Completed).unwrap();
    let q = SearchQuery::new(scan, SearchExpression::All(vec![]));
    let cfg = config();
    let path = dir.path().join("photo.csv");
    let receipt = export_configured_csv(&case, &q, &path, &cfg, None, Default::default()).unwrap();
    assert_eq!(receipt.records, 267);
    assert!(receipt.case_integrity_verified);
    let bytes = std::fs::read(&path).unwrap();
    let rows = parse_csv(&bytes);
    assert_eq!(rows.len(), 268);
    let preview = preview_csv(&case, &q, &cfg, None, 3, Default::default()).unwrap();
    assert!(preview.more);
    assert_eq!(preview.rows.len(), 3);
    for (i, row) in preview.rows.iter().enumerate() {
        for (j, cell) in row.iter().enumerate() {
            assert_eq!(
                serde_json::from_str::<Value>(&rows[i + 1][j]).unwrap(),
                serde_json::to_value(cell).unwrap()
            );
        }
    }
    assert!(rows[267][2].contains("266"));
    assert!(export_configured_csv(&case, &q, &path, &cfg, None, Default::default()).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    let small = dir.path().join("small.csv");
    let limits = AnalysisLimits {
        max_bytes: 20,
        ..Default::default()
    };
    assert!(export_configured_csv(&case, &q, &small, &cfg, None, limits).is_err());
    assert!(!small.exists());
    let budget = AnalysisLimits {
        max_records: 2,
        ..Default::default()
    };
    assert!(
        export_configured_csv(
            &case,
            &q,
            dir.path().join("records.csv"),
            &cfg,
            None,
            budget
        )
        .is_err()
    );
}
#[test]
fn config_roundtrip_version_labels_and_numeric_text_are_explicit() {
    let mut cfg = config();
    cfg.columns[0].representation = CsvRepresentation::TextArray;
    let bytes = serde_json::to_vec(&cfg).unwrap();
    assert_eq!(CsvColumnConfig::from_json(&bytes).unwrap(), cfg);
    let r = record("x.jpg");
    let row = csv_row(&r, &cfg, None, 1, Default::default()).unwrap();
    assert!(
        row[0].values[0]
            .as_str()
            .unwrap()
            .contains("18446744073709551615")
    );
    cfg.version = 2;
    assert!(cfg.validate().is_err());
    cfg.version = 1;
    cfg.columns.push(cfg.columns[0].clone());
    assert!(cfg.validate().is_err());
}

#[test]
fn timestamps_keep_original_precision_offset_and_cell_representation() {
    let mut r = record("time.jpg");
    let id = observation(&mut r, "clock", RawValue::Unsigned(1));
    let timestamp = TimestampValue {
        original: "2026:12:08 11:12:13.000400+09:00".into(),
        unix_seconds: Some(1796695933),
        nanosecond: Some(400000),
        utc_offset_minutes: Some(540),
        precision: TimestampPrecision::FractionalSecond,
    };
    claim(
        &mut r,
        id,
        NormalizedValue::Timestamp(timestamp.clone()),
        ClaimResolution::Accepted,
    );
    let cell = csv_row(&r, &config(), None, 1, Default::default())
        .unwrap()
        .remove(1);
    let preserved = &cell.values[0]["value"]["Timestamp"];
    assert_eq!(preserved["original"], timestamp.original);
    assert_eq!(preserved["nanosecond"], 400000);
    assert_eq!(preserved["utc_offset_minutes"], 540);
    assert_eq!(preserved["precision"], "FractionalSecond");
}
#[test]
fn source_revision_check_runs_again_before_publish() {
    use std::cell::Cell;
    let dir = tempfile::tempdir().unwrap();
    let case = CaseWorkspace::create(dir.path().join("pin.mxcase"), "CSV pin").unwrap();
    let scan = case.begin_scan("csv", "tests").unwrap();
    case.append_records(&scan, &[record("photo.jpg")]).unwrap();
    case.finish_scan(&scan, ScanStatus::Completed).unwrap();
    let q = SearchQuery::new(scan, SearchExpression::All(vec![]));
    let calls = Cell::new(0);
    let output = dir.path().join("stale.csv");
    assert!(
        export_configured_csv_checked(
            &case,
            &q,
            &output,
            &config(),
            None,
            Default::default(),
            || {
                calls.set(calls.get() + 1);
                if calls.get() == 2 {
                    Err(std::io::Error::other("stale caller snapshot"))
                } else {
                    Ok(())
                }
            }
        )
        .is_err()
    );
    assert_eq!(calls.get(), 2);
    assert!(!output.exists());
}

#[test]
fn suppressed_file_fields_distinguish_preexisting_absence() {
    let mut r = record("photo.jpg");
    let config = CsvColumnConfig {
        version: 1,
        columns: [
            CsvFileField::Sha256,
            CsvFileField::CreatedNs,
            CsvFileField::ModifiedNs,
        ]
        .into_iter()
        .enumerate()
        .map(|(i, field)| CsvColumn {
            label: i.to_string(),
            source: CsvColumnSource::File { field },
            representation: Default::default(),
        })
        .collect(),
    };
    let mut profile = RedactionProfile::privacy();
    profile.omit_digests = true;
    profile.omit_filesystem_times = true;
    let row = csv_row(&r, &config, Some(&profile), 1, Default::default()).unwrap();
    assert_eq!(row[0].state, CsvValueState::Missing);
    assert_eq!(row[1].state, CsvValueState::Redacted);
    assert_eq!(row[2].state, CsvValueState::Missing);
    r.digests.push(ContentDigest {
        algorithm: DigestAlgorithm::Sha256,
        bytes: vec![42; 32],
    });
    assert_eq!(
        csv_row(&r, &config, Some(&profile), 1, Default::default()).unwrap()[0].state,
        CsvValueState::Redacted
    );
}
