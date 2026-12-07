use metaxtract_analysis::{
    diff,
    disk_diff::{self, Change, Comparison, ComparisonOptions, DetailSection, Moved, PathEntry},
    jobs::{JobControl, JobLimits, JobStatus},
    redaction::RedactionProfile,
};
use metaxtract_schema::*;
use metaxtract_storage::{CaseWorkspace, ScanStatus, SearchExpression, SearchQuery};
use serde_json::Value;

fn record(path: &str, hash: Option<u8>, size: u64) -> ExtractionRecord {
    let mut r = ExtractionRecord::new(SourceDescriptor {
        path: EvidencePath::root(RelativePath::parse(path).unwrap()),
        kind: SourceKind::File,
        identity: FileIdentity {
            size_bytes: size,
            created_ns: None,
            modified_ns: None,
            stable_id: None,
        },
        declared_media_type: None,
        detected_media_type: None,
    });
    if let Some(hash) = hash {
        r.digests.push(ContentDigest {
            algorithm: DigestAlgorithm::Sha256,
            bytes: vec![hash; 32],
        });
    }
    r
}
fn observation(r: &mut ExtractionRecord, name: &str, value: RawValue) {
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
}
fn fixture() -> (
    tempfile::TempDir,
    CaseWorkspace,
    SearchQuery,
    SearchQuery,
    Vec<ExtractionRecord>,
    Vec<ExtractionRecord>,
) {
    let temp = tempfile::tempdir().unwrap();
    let case =
        CaseWorkspace::create(temp.path().join("comparison.mxcase"), "Disk comparison").unwrap();
    let mut before = vec![
        record("private/a", Some(1), 10),
        record("private/b", Some(2), 10),
        record("private/gone", Some(3), 10),
        record("private/move-old", Some(4), 10),
        record("private/amb-old-a", Some(5), 10),
        record("private/amb-old-b", Some(5), 10),
        record("private/size-old", Some(6), 10),
        record("private/nohash-old", None, 10),
    ];
    observation(&mut before[1], "nullable", RawValue::Null);
    let mut after = vec![
        before[0].clone(),
        before[1].clone(),
        record("private/new", Some(7), 10),
        record("private/move-new", Some(4), 10),
        record("private/amb-new-a", Some(5), 10),
        record("private/amb-new-b", Some(5), 10),
        record("private/size-new", Some(6), 11),
        record("private/nohash-new", None, 10),
    ];
    after[1].observations[0].interpreted_value = Some(RawValue::Null);
    observation(&mut after[1], "new-field", RawValue::Unsigned(u64::MAX));
    for i in 0..130 {
        before.push(record(&format!("private/unchanged-{i:03}"), Some(100), 20));
        after.push(before.last().unwrap().clone());
    }
    // Tail values must participate even beyond a former display-sized prefix.
    before.push(record("private/z-tail-old", Some(42), 10));
    after.push(record("private/z-tail-new", Some(42), 10));
    let mut scans = vec![];
    for records in [&before, &after] {
        let scan = case.begin_scan("synthetic-api-fixtures", "tests").unwrap();
        for page in records.chunks(32) {
            case.append_records(&scan, page).unwrap();
        }
        case.finish_scan(&scan, ScanStatus::Completed).unwrap();
        scans.push(scan);
    }
    (
        temp,
        case,
        SearchQuery::new(scans[0].clone(), SearchExpression::All(vec![])),
        SearchQuery::new(scans[1].clone(), SearchExpression::All(vec![])),
        before,
        after,
    )
}
fn pages(job: &Comparison, section: &str) -> Vec<Value> {
    let mut out = vec![];
    let mut offset = 0;
    loop {
        let page = job.page(section, offset, 3).unwrap();
        out.extend(page.items);
        if let Some(next) = page.next_offset {
            offset = next
        } else {
            break;
        }
    }
    out
}
fn details(job: &Comparison, change: &Change) -> diff::RecordDiff {
    let mut fields = vec![];
    let mut claims = vec![];
    for section in [DetailSection::Fields, DetailSection::Claims] {
        let mut offset = 0;
        loop {
            let page = job
                .detail(
                    change.before_record_id,
                    change.after_record_id,
                    section,
                    offset,
                    1,
                    JobControl::new(),
                )
                .unwrap();
            for item in page.items {
                match section {
                    DetailSection::Fields => {
                        fields.push(serde_json::from_value::<diff::FieldChange>(item).unwrap())
                    }
                    DetailSection::Claims => {
                        claims.push(serde_json::from_value::<diff::ClaimChange>(item).unwrap())
                    }
                }
            }
            if let Some(next) = page.next_offset {
                offset = next
            } else {
                break;
            }
        }
    }
    diff::RecordDiff {
        before_path: change.before_path.clone(),
        after_path: change.after_path.clone(),
        content_changed: change.content_changed,
        fields,
        claims,
    }
}
#[test]
fn disk_join_matches_legacy_paths_unique_moves_order_and_lazy_details() {
    let (_temp, case, before, after, old, new) = fixture();
    let job = disk_diff::compare(
        &case,
        &before,
        &after,
        &Default::default(),
        JobLimits {
            max_working_bytes: 1024 * 1024,
            ..Default::default()
        },
        JobControl::new(),
    )
    .unwrap();
    assert_eq!(
        job.summary().status,
        JobStatus::Complete,
        "{:?}",
        job.summary()
    );
    assert!(job.summary().case_integrity_verified);
    assert_eq!(
        job.summary().processed_records,
        (old.len() + new.len()) as u64
    );
    let expected = diff::compare_scans(&old, &new, Default::default()).unwrap();
    let actual = diff::ScanDiff {
        added: pages(&job, "added")
            .into_iter()
            .map(|v| serde_json::from_value::<PathEntry>(v).unwrap().path)
            .collect(),
        removed: pages(&job, "removed")
            .into_iter()
            .map(|v| serde_json::from_value::<PathEntry>(v).unwrap().path)
            .collect(),
        changed: pages(&job, "changed")
            .into_iter()
            .map(|v| details(&job, &serde_json::from_value(v).unwrap()))
            .collect(),
        relocations: pages(&job, "relocations")
            .into_iter()
            .map(|v| serde_json::from_value::<Moved>(v).unwrap().relocation)
            .collect(),
    };
    assert_eq!(
        serde_json::to_value(&actual).unwrap(),
        serde_json::to_value(&expected).unwrap()
    );
    assert!(
        actual
            .relocations
            .iter()
            .any(|m| m.before.to_string().ends_with("z-tail-old"))
    );
    let change: Change = serde_json::from_value(pages(&job, "changed")[0].clone()).unwrap();
    let page = job
        .detail(
            change.before_record_id,
            change.after_record_id,
            DetailSection::Fields,
            0,
            128,
            JobControl::new(),
        )
        .unwrap();
    assert!(page.items.iter().any(|v| v["before_state"] == "Missing"));
    assert!(page.items.iter().any(|v| v["before_state"] == "Null"));
    assert!(
        job.detail(
            change.before_record_id,
            change.after_record_id + 100000,
            DetailSection::Fields,
            0,
            1,
            JobControl::new()
        )
        .is_err()
    );
    let cancelled = JobControl::new();
    cancelled.cancel();
    assert_eq!(
        job.detail(
            change.before_record_id,
            change.after_record_id,
            DetailSection::Fields,
            0,
            1,
            cancelled
        )
        .unwrap_err()
        .kind(),
        std::io::ErrorKind::Interrupted
    );
}
#[test]
fn resource_cancellation_staleness_and_redaction_never_publish_false_complete() {
    let (_temp, case, before, after, _old, _new) = fixture();
    let control = JobControl::new();
    control.cancel();
    let cancelled = disk_diff::compare(
        &case,
        &before,
        &after,
        &Default::default(),
        Default::default(),
        control,
    )
    .unwrap();
    assert_eq!(cancelled.summary().status, JobStatus::Cancelled);
    let temp = cancelled.temporary_path().to_owned();
    drop(cancelled);
    assert!(!temp.exists());
    let limited = disk_diff::compare(
        &case,
        &before,
        &after,
        &Default::default(),
        JobLimits {
            max_disk_bytes: 64 * 1024,
            ..Default::default()
        },
        JobControl::new(),
    )
    .unwrap();
    assert_eq!(
        limited.summary().status,
        JobStatus::LimitReached,
        "{:?}",
        limited.summary()
    );
    let mut profile = RedactionProfile::privacy();
    profile.hide_paths = true;
    profile.omit_digests = true;
    let redacted = disk_diff::compare(
        &case,
        &before,
        &after,
        &ComparisonOptions {
            redaction: Some(profile),
        },
        Default::default(),
        JobControl::new(),
    )
    .unwrap();
    assert_eq!(
        redacted.summary().status,
        JobStatus::Complete,
        "{:?}",
        redacted.summary()
    );
    assert!(pages(&redacted, "relocations").is_empty());
    for section in ["added", "removed", "changed"] {
        assert!(
            !serde_json::to_string(&pages(&redacted, section))
                .unwrap()
                .contains("private/")
        );
    }
    assert!(
        !serde_json::to_string(&redacted.public_summary())
            .unwrap()
            .contains("private/")
    );
    // A new scan changes the case revision; old result membership is no longer current.
    case.begin_scan("another-source", "tests").unwrap();
    assert!(redacted.page("changed", 0, 3).is_err());
}
