//! Product-sized synthetic API coverage; actual file/GUI measurements are separate.
use metaxtract_analysis::{
    disk_diff,
    jobs::{JobControl, JobLimits, JobStatus},
    reporting::{ReportFormat, ReportOptions},
    scoped::{self, AnalysisKind, AnalysisOptions},
    streamed_report::{self, ReportControl, ReportLimits},
};
use metaxtract_schema::*;
use metaxtract_storage::{CaseWorkspace, ScanStatus, SearchExpression, SearchQuery};
use std::time::Instant;

fn text(value: &str) -> RawValue {
    RawValue::Text(TextValue {
        text: value.into(),
        original_encoding: Some("UTF-8".into()),
        language: None,
        encoded_bytes: None,
        lossless: true,
    })
}
fn observe(record: &mut ExtractionRecord, name: &str, value: RawValue) -> ObservationId {
    let id = ObservationId::new(record.observations.len() as u64);
    record.observations.push(MetadataObservation {
        id,
        tag: TagIdentity {
            namespace: "scale.fixture".into(),
            code: TagCode::Text(name.into()),
            name: Some(name.into()),
        },
        raw_value: value,
        interpreted_value: None,
        unit: None,
        provenance: Provenance {
            parser: ParserDescriptor {
                id: "scale.fixture".into(),
                name: "Synthetic API fixture".into(),
                version: "1".into(),
                library: None,
            },
            source: record.source.path.clone(),
            stream_id: None,
            source_range: None,
            method: ExtractionMethod::Direct,
            sequence: id.get(),
        },
    });
    id
}
fn claim(record: &mut ExtractionRecord, key: &str, value: NormalizedValue) {
    let observation = observe(record, key, text("synthetic direct observation"));
    record.claims.push(NormalizedClaim {
        id: ClaimId::new(record.claims.len() as u64),
        key: CanonicalKey::parse(key).unwrap(),
        value,
        supporting_observations: vec![observation],
        contradicting_observations: vec![],
        supporting_parsers: vec!["scale.fixture".into()],
        dissenting_parsers: vec![],
        confidence: Confidence::new(1000, vec![ConfidenceBasis::DirectTag]).unwrap(),
        agreement: AgreementLevel::SingleParser,
        resolution: ClaimResolution::Accepted,
    });
}
fn random_hash(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e3779b97f4a7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
    x ^ (x >> 31)
}
fn record(i: usize) -> ExtractionRecord {
    let mut record = ExtractionRecord::new(SourceDescriptor {
        path: EvidencePath::root(RelativePath::parse(format!("scale/{i:05}.jpg")).unwrap()),
        kind: SourceKind::File,
        identity: FileIdentity {
            size_bytes: 10,
            created_ns: None,
            modified_ns: None,
            stable_id: None,
        },
        declared_media_type: None,
        detected_media_type: Some("image/jpeg".into()),
    });
    let source = if i >= 10048 { 4097 } else { i };
    let mut digest = vec![0; 32];
    digest[..8].copy_from_slice(&(source as u64).to_be_bytes());
    record.digests.push(ContentDigest {
        algorithm: DigestAlgorithm::Sha256,
        bytes: digest,
    });
    if !(4098..10048).contains(&i) {
        let hash = random_hash(source as u64);
        let mut pixels = vec![];
        for y in 0..8 {
            let mut p = 128u8;
            pixels.extend([p; 3]);
            for x in 0..8 {
                p = if hash & (1 << (63 - y * 8 - x)) != 0 {
                    p - 1
                } else {
                    p + 1
                };
                pixels.extend([p; 3]);
            }
        }
        observe(&mut record, "preview_format", text("RGB24"));
        observe(&mut record, "preview_width", RawValue::Unsigned(9));
        observe(&mut record, "preview_height", RawValue::Unsigned(8));
        observe(&mut record, "preview_pixels", RawValue::Bytes(pixels));
        claim(
            &mut record,
            "location.gps",
            NormalizedValue::GeoPoint(GeoPoint {
                latitude: -60.0 + (source / 100) as f64,
                longitude: -170.0 + (source % 100) as f64 * 3.0,
                altitude_meters: None,
                horizontal_accuracy_meters: None,
            }),
        );
    }
    if i >= 10048 {
        claim(
            &mut record,
            "metadata.created",
            NormalizedValue::Timestamp(
                metaxtract_analysis::timestamp::parse_timestamp("2026:12:08 10:00:00", None)
                    .unwrap(),
            ),
        );
    }
    record
}
fn rows(job: &metaxtract_analysis::jobs::ScopedJob, section: &str) -> Vec<serde_json::Value> {
    let mut values = Vec::new();
    let mut offset = 0;
    loop {
        let page = job.page(section, offset, 128).unwrap();
        values.extend(page.items);
        match page.next_offset {
            Some(next) => offset = next,
            None => break,
        }
    }
    values
}
#[test]
fn ten_thousand_records_include_tail_visual_geo_diff_and_streamed_report() {
    let started = Instant::now();
    let temp = tempfile::tempdir().unwrap();
    let case =
        CaseWorkspace::create(temp.path().join("large.mxcase"), "Synthetic API scale").unwrap();
    let first = case.begin_scan("synthetic-api-10050", "scale").unwrap();
    for start in (0..10050).step_by(64) {
        let page: Vec<_> = (start..(start + 64).min(10050)).map(record).collect();
        case.append_records(&first, &page).unwrap();
    }
    case.finish_scan(&first, ScanStatus::Completed).unwrap();
    let query = SearchQuery::new(first.clone(), SearchExpression::All(vec![]));
    let limits = JobLimits {
        max_working_bytes: 1024 * 1024,
        ..Default::default()
    };
    let mut metrics = Vec::new();
    for kind in [
        AnalysisKind::Timeline,
        AnalysisKind::Findings,
        AnalysisKind::ExactDuplicates,
        AnalysisKind::VisualSimilarity,
        AnalysisKind::Geographic,
    ] {
        let job = scoped::run(
            &case,
            &query,
            kind,
            &AnalysisOptions::default(),
            limits,
            JobControl::new(),
        )
        .unwrap();
        assert_eq!(
            job.summary().status,
            JobStatus::Complete,
            "{:?}",
            job.summary()
        );
        assert_eq!(job.summary().processed_records, 10050);
        assert!(job.summary().disk_bytes > 0);
        match kind {
            AnalysisKind::Timeline => {
                let events = rows(&job, "timeline");
                assert_eq!(events.len(), 2);
                assert!(
                    events
                        .iter()
                        .any(|event| event.to_string().contains("10049.jpg"))
                );
            }
            AnalysisKind::ExactDuplicates => {
                let groups = rows(&job, "exact_duplicates");
                assert_eq!(groups.len(), 1);
                assert_eq!(groups[0]["member_count"], 3);
            }
            AnalysisKind::VisualSimilarity => {
                let matches = rows(&job, "visually_similar");
                assert!(
                    matches.iter().any(|m| m.to_string().contains("10049.jpg")),
                    "known tail pair missing"
                );
                assert!(job.summary().comparisons < 4100 * 4099 / 2);
            }
            AnalysisKind::Geographic => {
                let groups = rows(&job, "clusters");
                assert!(
                    groups.iter().any(|g| g["member_count"] == 3),
                    "known tail location component missing: {groups:?}"
                );
                assert!(job.summary().comparisons < 4100 * 4099 / 2);
            }
            _ => {}
        }
        metrics.push(serde_json::to_value(job.summary()).unwrap());
        let path = job.temporary_path().to_owned();
        drop(job);
        assert!(!path.exists(), "temporary analysis store leaked");
    }
    let second = case.begin_scan("synthetic-api-second", "scale").unwrap();
    for start in (0..10050).step_by(64) {
        let page: Vec<_> = (start..(start + 64).min(10050))
            .map(|i| {
                let mut r = record(i);
                if i == 10049 {
                    observe(&mut r, "tail_changed", RawValue::Null);
                }
                r
            })
            .collect();
        case.append_records(&second, &page).unwrap();
    }
    case.finish_scan(&second, ScanStatus::Completed).unwrap();
    let after = SearchQuery::new(second, SearchExpression::All(vec![]));
    let comparison = disk_diff::compare(
        &case,
        &query,
        &after,
        &Default::default(),
        limits,
        JobControl::new(),
    )
    .unwrap();
    assert_eq!(
        comparison.summary().status,
        JobStatus::Complete,
        "{:?}",
        comparison.summary()
    );
    let changed = comparison.page("changed", 0, 128).unwrap();
    assert_eq!(changed.total, 1);
    assert!(changed.items[0].to_string().contains("10049.jpg"));
    metrics.push(serde_json::to_value(comparison.summary()).unwrap());
    let mut report = streamed_report::build(
        &case,
        &after,
        &ReportOptions::new("Scale", "fixture", 0),
        Some(&query),
        false,
        ReportLimits {
            job: limits,
            ..Default::default()
        },
        ReportControl::new(),
        |_, _, _| Ok(None),
    )
    .unwrap();
    let output = temp.path().join("report.json");
    report.write(&output, ReportFormat::Json, None).unwrap();
    let body = std::fs::read_to_string(&output).unwrap();
    assert!(body.contains("10049.jpg"));
    assert!(body.contains("metaxtract-investigation-report-v2"));
    assert!(
        report.write(&output, ReportFormat::Json, None).is_err(),
        "existing output was overwritten"
    );
    println!(
        "METAXTRACT_SCALE {}",
        serde_json::json!({"input_records":10050,"visual_fingerprints":4100,"geographic_samples":4100,"working_budget_bytes":limits.max_working_bytes,"elapsed_ms":started.elapsed().as_millis(),"report_bytes":body.len(),"jobs":metrics})
    );
}
