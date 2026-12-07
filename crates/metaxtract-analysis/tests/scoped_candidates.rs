use metaxtract_analysis::{
    self as analysis, duplicates, geo,
    jobs::{JobControl, JobLimits, JobStatus, ScopedJob},
    scoped::{
        self, AnalysisKind, AnalysisOptions, ClusterHeader, ContentMatch, Location, SampleMember,
        TrackHeader, VisualMatch,
    },
};
use metaxtract_schema::*;
use metaxtract_storage::{CaseWorkspace, ScanStatus, SearchExpression, SearchQuery};
use serde_json::Value;
use std::collections::BTreeMap;

fn record(i: usize) -> ExtractionRecord {
    ExtractionRecord::new(SourceDescriptor {
        path: EvidencePath::root(RelativePath::parse(format!("private/{i:05}.jpg")).unwrap()),
        kind: SourceKind::File,
        identity: FileIdentity {
            size_bytes: 10,
            created_ns: None,
            modified_ns: None,
            stable_id: None,
        },
        declared_media_type: None,
        detected_media_type: Some("image/jpeg".into()),
    })
}
fn text(t: &str) -> RawValue {
    RawValue::Text(TextValue {
        text: t.into(),
        original_encoding: Some("UTF-8".into()),
        language: None,
        encoded_bytes: None,
        lossless: true,
    })
}
fn observe(r: &mut ExtractionRecord, name: &str, value: RawValue) -> ObservationId {
    let id = ObservationId::new(r.observations.len() as u64);
    r.observations.push(MetadataObservation {
        id,
        tag: TagIdentity {
            namespace: "fixture".into(),
            code: TagCode::Text(name.into()),
            name: Some(name.into()),
        },
        raw_value: value,
        interpreted_value: None,
        unit: None,
        provenance: Provenance {
            parser: ParserDescriptor {
                id: "fixture".into(),
                name: "Synthetic API fixture".into(),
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
fn preview(r: &mut ExtractionRecord, hash: u64) {
    let mut pixels = vec![];
    for y in 0..8 {
        let mut value = 128u8;
        pixels.extend([value; 3]);
        for x in 0..8 {
            value = if hash & (1 << (63 - y * 8 - x)) != 0 {
                value - 1
            } else {
                value + 1
            };
            pixels.extend([value; 3]);
        }
    }
    observe(r, "preview_format", text("RGB24"));
    observe(r, "preview_width", RawValue::Unsigned(9));
    observe(r, "preview_height", RawValue::Unsigned(8));
    observe(r, "preview_pixels", RawValue::Bytes(pixels));
}
fn claim(r: &mut ExtractionRecord, key: &str, value: NormalizedValue) {
    let observation = observe(r, "source_value", text("explicit synthetic claim"));
    r.claims.push(NormalizedClaim {
        id: ClaimId::new(r.claims.len() as u64),
        key: CanonicalKey::parse(key).unwrap(),
        value,
        supporting_observations: vec![observation],
        contradicting_observations: vec![],
        supporting_parsers: vec!["fixture".into()],
        dissenting_parsers: vec![],
        confidence: Confidence::new(1000, vec![ConfidenceBasis::DirectTag]).unwrap(),
        agreement: AgreementLevel::SingleParser,
        resolution: ClaimResolution::Accepted,
    });
}
fn point(lat: f64, lon: f64) -> GeoPoint {
    GeoPoint {
        latitude: lat,
        longitude: lon,
        altitude_meters: None,
        horizontal_accuracy_meters: None,
    }
}
fn case(records: &[ExtractionRecord]) -> (tempfile::TempDir, CaseWorkspace, SearchQuery) {
    let temp = tempfile::tempdir().unwrap();
    let case = CaseWorkspace::create(
        temp.path().join("test.mxcase"),
        "Exact candidate regression",
    )
    .unwrap();
    let scan = case.begin_scan("synthetic-api-fixtures", "tests").unwrap();
    for page in records.chunks(64) {
        case.append_records(&scan, page).unwrap();
    }
    case.finish_scan(&scan, ScanStatus::Completed).unwrap();
    (
        temp,
        case,
        SearchQuery::new(scan, SearchExpression::All(vec![])),
    )
}
fn pages(job: &ScopedJob, section: &str, group: Option<&str>) -> Vec<Value> {
    let mut values = vec![];
    let mut offset = 0;
    loop {
        let p = job.page_group(section, group, offset, 7).unwrap();
        values.extend(p.items);
        if let Some(n) = p.next_offset {
            offset = n
        } else {
            break;
        }
    }
    values
}
fn complete(job: &ScopedJob) {
    assert_eq!(
        job.summary().status,
        JobStatus::Complete,
        "{:?}",
        job.summary()
    );
    assert!(job.summary().case_integrity_verified);
}
#[test]
fn visual_index_matches_all_pairs_scores_order_and_original_evidence() {
    let hashes = [
        0,
        1,
        255,
        511,
        u64::MAX,
        0x0123456789abcdef,
        0x0123456789abcdef,
        0xfedcba9876543210,
        0x8080808080808080,
        0x00000000000000ff,
    ];
    let records: Vec<_> = hashes
        .iter()
        .enumerate()
        .map(|(i, h)| {
            let mut r = record(i);
            preview(&mut r, *h);
            r
        })
        .collect();
    let (_temp, case, query) = case(&records);
    let values: Vec<_> = records
        .iter()
        .flat_map(|r| duplicates::record_visual_fingerprints(r, Default::default()).unwrap())
        .collect();
    assert_eq!(values.iter().map(|f| f.dhash).collect::<Vec<_>>(), hashes);
    for threshold in [0, 1, 8, 31, 63, 64] {
        let job = scoped::run(
            &case,
            &query,
            AnalysisKind::VisualSimilarity,
            &AnalysisOptions {
                visual_hamming_distance: threshold,
                ..Default::default()
            },
            Default::default(),
            JobControl::new(),
        )
        .unwrap();
        complete(&job);
        let expected =
            duplicates::visually_similar(&values, threshold, Default::default()).unwrap();
        let actual: Vec<_> = pages(&job, "visually_similar", None)
            .into_iter()
            .map(|v| {
                let m: VisualMatch = serde_json::from_value(v).unwrap();
                assert!(m.first_record_id > 0 && m.second_record_id > 0);
                assert_eq!(m.first_observation, ObservationId::new(3));
                m.similarity
            })
            .collect();
        assert_eq!(
            serde_json::to_value(actual).unwrap(),
            serde_json::to_value(expected).unwrap(),
            "threshold={threshold}"
        );
    }
}
#[test]
fn spatial_candidates_preserve_dateline_poles_boundaries_components_and_tracks() {
    let points = [
        point(0.0, 179.9999),
        point(0.0, -179.9999),
        point(90.0, -160.0),
        point(90.0, 160.0),
        point(37.5, 127.0),
        point(37.5, 127.0),
        point(0.0, 0.0),
        point(0.0, 0.001),
        point(0.0, 0.002),
        point(-90.0, 0.0),
        point(-90.0, 90.0),
        point(10.0, 20.0),
    ];
    let records: Vec<_> = points
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let mut r = record(i);
            claim(&mut r, "location.gps", NormalizedValue::GeoPoint(*p));
            if i != 11 {
                claim(
                    &mut r,
                    "metadata.captured",
                    NormalizedValue::Timestamp(
                        analysis::timestamp::parse_timestamp(
                            &format!("2025-01-01T00:{:02}:00Z", i * 2),
                            None,
                        )
                        .unwrap(),
                    ),
                );
            }
            r
        })
        .collect();
    let (_temp, case, query) = case(&records);
    let samples = geo::locations(&records, Default::default()).unwrap();
    let groups: BTreeMap<_, _> = records
        .iter()
        .map(|r| (r.source.path.to_string(), "explicit-test-track".into()))
        .collect();
    let boundary = geo::distance_meters(points[6], points[7]).unwrap();
    for radius in [
        0.0,
        50.0,
        boundary,
        boundary - 1e-8,
        std::f64::consts::PI * 6_371_008.8,
    ] {
        let options = AnalysisOptions {
            cluster_radius_meters: radius,
            track_groups: groups.clone(),
            track_max_gap_seconds: 180,
            ..Default::default()
        };
        let job = scoped::run(
            &case,
            &query,
            AnalysisKind::Geographic,
            &options,
            Default::default(),
            JobControl::new(),
        )
        .unwrap();
        complete(&job);
        let locations: Vec<_> = pages(&job, "locations", None)
            .into_iter()
            .map(|v| serde_json::from_value::<Location>(v).unwrap().sample)
            .collect();
        assert_eq!(
            serde_json::to_value(&locations).unwrap(),
            serde_json::to_value(&samples).unwrap()
        );
        let expected = geo::clusters(&samples, radius, 2, Default::default()).unwrap();
        let actual: Vec<_> = pages(&job, "clusters", None)
            .into_iter()
            .map(|v| {
                let h: ClusterHeader = serde_json::from_value(v).unwrap();
                let members: Vec<_> = pages(&job, "cluster_members", Some(&h.group))
                    .into_iter()
                    .map(|v| {
                        serde_json::from_value::<SampleMember>(v)
                            .unwrap()
                            .sample_index as usize
                    })
                    .collect();
                assert_eq!(h.member_count, members.len() as u64);
                geo::GeoCluster {
                    members,
                    centroid: h.centroid,
                }
            })
            .collect();
        assert_eq!(
            serde_json::to_value(actual).unwrap(),
            serde_json::to_value(expected).unwrap(),
            "radius={radius}"
        );
        let expected = geo::tracks(&samples, &groups, 180, 100.0, Default::default()).unwrap();
        let actual: Vec<_> = pages(&job, "tracks", None)
            .into_iter()
            .map(|v| {
                let h: TrackHeader = serde_json::from_value(v).unwrap();
                let members: Vec<_> = pages(&job, "track_members", Some(&h.group))
                    .into_iter()
                    .map(|v| {
                        serde_json::from_value::<SampleMember>(v)
                            .unwrap()
                            .sample_index as usize
                    })
                    .collect();
                let outliers: Vec<(usize, usize)> = pages(&job, "track_outliers", Some(&h.group))
                    .into_iter()
                    .map(|v| serde_json::from_value(v).unwrap())
                    .collect();
                assert_eq!(h.speed_outlier_count, outliers.len() as u64);
                geo::Track {
                    group: h.name,
                    samples: members,
                    distance_meters: h.distance_meters,
                    speed_outliers: outliers,
                }
            })
            .collect();
        assert_eq!(
            serde_json::to_value(actual).unwrap(),
            serde_json::to_value(expected.segments).unwrap()
        );
        assert_eq!(
            pages(&job, "track_unresolved", None),
            serde_json::to_value(expected.unresolved)
                .unwrap()
                .as_array()
                .unwrap()
                .to_vec()
        );
    }
}
#[test]
fn dense_inputs_hit_explicit_limits_and_content_without_sources_is_not_run() {
    let records: Vec<_> = (0..70)
        .map(|i| {
            let mut r = record(i);
            preview(&mut r, 0);
            claim(
                &mut r,
                "location.gps",
                NormalizedValue::GeoPoint(point(37.0, 127.0)),
            );
            r
        })
        .collect();
    let (_temp, case, query) = case(&records);
    for kind in [AnalysisKind::VisualSimilarity, AnalysisKind::Geographic] {
        let job = scoped::run(
            &case,
            &query,
            kind,
            &Default::default(),
            JobLimits {
                max_comparisons: 100,
                ..Default::default()
            },
            JobControl::new(),
        )
        .unwrap();
        assert_eq!(
            job.summary().status,
            JobStatus::LimitReached,
            "{:?}",
            job.summary()
        );
        assert!(
            job.summary()
                .reason
                .as_ref()
                .unwrap()
                .contains("comparison")
        );
    }
    let job = scoped::run(
        &case,
        &query,
        AnalysisKind::ContentSimilarity,
        &Default::default(),
        Default::default(),
        JobControl::new(),
    )
    .unwrap();
    assert_eq!(job.summary().status, JobStatus::NotRun);
    assert_eq!(job.summary().processed_records, 70);
    assert!(job.summary().case_integrity_verified);
}
#[test]
fn content_inverted_index_preserves_exact_jaccard_and_redaction() {
    use sha2::{Digest, Sha256};
    let bytes: Vec<Vec<u8>> = (0..6)
        .map(|i| {
            let mut v = vec![17; 16384];
            v.extend(vec![i as u8; 100 + i]);
            v
        })
        .collect();
    let records: Vec<_> = bytes
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let mut r = record(5 - i);
            r.source.identity.size_bytes = v.len() as u64;
            r.digests.push(ContentDigest {
                algorithm: DigestAlgorithm::Sha256,
                bytes: Sha256::digest(v).to_vec(),
            });
            r
        })
        .collect();
    let fingerprints: Vec<_> = bytes
        .iter()
        .zip(&records)
        .map(|(v, r)| duplicates::fingerprint_content(v.as_slice(), r, Default::default()).unwrap())
        .collect();
    let (_temp, case, query) = case(&records);
    for threshold in [0, 1, 800, 1000] {
        let mut index = 0;
        let job = scoped::run_with_fingerprints(
            &case,
            &query,
            AnalysisKind::ContentSimilarity,
            &AnalysisOptions {
                content_threshold_millis: threshold,
                ..Default::default()
            },
            Default::default(),
            JobControl::new(),
            |_, _, _| {
                let f = fingerprints[index].clone();
                index += 1;
                Ok(Some(f))
            },
        )
        .unwrap();
        complete(&job);
        let expected = duplicates::near(&fingerprints, threshold, Default::default()).unwrap();
        let actual: Vec<_> = pages(&job, "content_similar", None)
            .into_iter()
            .map(|v| {
                serde_json::from_value::<ContentMatch>(v)
                    .unwrap()
                    .similarity
            })
            .collect();
        assert_eq!(
            serde_json::to_value(actual).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
    }
    let mut profile = analysis::redaction::RedactionProfile::privacy();
    profile.hide_paths = true;
    profile.omit_digests = true;
    let mut index = 0;
    let job = scoped::run_with_fingerprints(
        &case,
        &query,
        AnalysisKind::ContentSimilarity,
        &AnalysisOptions {
            redaction: Some(profile),
            ..Default::default()
        },
        Default::default(),
        JobControl::new(),
        |_, _, _| {
            let f = fingerprints[index].clone();
            index += 1;
            Ok(Some(f))
        },
    )
    .unwrap();
    assert_eq!(job.summary().status, JobStatus::NotRun);
    assert_eq!(job.summary().counts["content_fingerprints_withheld"], 6);
    assert!(
        !serde_json::to_string(&job.public_summary())
            .unwrap()
            .contains("private/")
    );
}

#[test]
fn streamed_core_sections_match_the_small_legacy_report_and_label_dense_limits() {
    use analysis::{
        reporting::{self, ReportFormat, ReportOptions},
        streamed_report::{self, ReportControl, ReportLimits},
    };
    let records: Vec<_> = (0..8)
        .map(|i| {
            let mut r = record(i);
            preview(
                &mut r,
                if i > 5 {
                    0
                } else {
                    (i as u64).wrapping_mul(0x12345678abcdef)
                },
            );
            claim(
                &mut r,
                "location.gps",
                NormalizedValue::GeoPoint(point(37.5 + i as f64 * 0.00001, 127.0)),
            );
            claim(
                &mut r,
                "metadata.captured",
                NormalizedValue::Timestamp(
                    analysis::timestamp::parse_timestamp(
                        &format!("2025-01-01T00:{i:02}:00Z"),
                        None,
                    )
                    .unwrap(),
                ),
            );
            r.digests.push(ContentDigest {
                algorithm: DigestAlgorithm::Sha256,
                bytes: vec![if i == 7 { 0 } else { i as u8 }; 32],
            });
            r
        })
        .collect();
    let (temp, case, query) = case(&records);
    let mut options = ReportOptions::new("Parity report", "Analyst", 1);
    options.track_groups = records
        .iter()
        .map(|r| (r.source.path.to_string(), "explicit-track".into()))
        .collect();
    let legacy =
        reporting::build_report(&case, &query, &options, None, None, Default::default()).unwrap();
    let mut report = streamed_report::build(
        &case,
        &query,
        &options,
        None,
        false,
        ReportLimits {
            job: JobLimits {
                max_working_bytes: 1024 * 1024,
                ..Default::default()
            },
            ..Default::default()
        },
        ReportControl::new(),
        |_, _, _| Ok(None),
    )
    .unwrap();
    let path = temp.path().join("parity.json");
    report.write(&path, ReportFormat::Json, None).unwrap();
    let value: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    macro_rules! equal {
        ($field:ident,$ty:ty) => {
            assert_eq!(
                serde_json::to_value(
                    serde_json::from_value::<$ty>(value[stringify!($field)].clone()).unwrap()
                )
                .unwrap(),
                serde_json::to_value(&legacy.$field).unwrap(),
                stringify!($field)
            );
        };
    }
    equal!(timeline, Vec<analysis::provenance::TimelineEvent>);
    equal!(exact_duplicates, Vec<duplicates::ExactGroup>);
    equal!(visually_similar, Vec<duplicates::SimilarityMatch>);
    equal!(locations, Vec<geo::GeoSample>);
    equal!(clusters, Vec<geo::GeoCluster>);
    equal!(tracks, geo::Tracks);
    assert_eq!(value["records"].as_array().unwrap().len(), 8);
    assert_eq!(
        value["coverage"]["analyses"]["visually_similar"]["status"],
        "Complete"
    );
    drop(report);
    let mut limited = streamed_report::build(
        &case,
        &query,
        &options,
        None,
        false,
        ReportLimits {
            job: JobLimits {
                max_comparisons: 1,
                ..Default::default()
            },
            ..Default::default()
        },
        ReportControl::new(),
        |_, _, _| Ok(None),
    )
    .unwrap();
    assert_eq!(limited.header()["status"], "Partial");
    let path = temp.path().join("partial.json");
    limited.write(&path, ReportFormat::Json, None).unwrap();
    let value: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(value["records"].as_array().unwrap().len(), 8);
    assert_eq!(
        value["coverage"]["analyses"]["timeline"]["status"],
        "Complete"
    );
    assert_eq!(
        value["coverage"]["analyses"]["visually_similar"]["status"],
        "LimitReached"
    );
    assert!(value["timeline"].as_array().unwrap().len() >= 8);
}
